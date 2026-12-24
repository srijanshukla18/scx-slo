package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const (
	AnnotationBudget     = "scx-slo/budget-ms"
	AnnotationImportance = "scx-slo/importance"
	PinnedMapPath        = "/sys/fs/bpf/slo_map"
	CgroupRoot           = "/sys/fs/cgroup"

	// Defaults and bounds, matching include/scx_slo.h
	defaultBudgetMs   = 100
	minBudgetMs       = 1
	maxBudgetMs       = 10_000
	defaultImportance = 50
	minImportance     = 1
	maxImportance     = 100

	// flagWatcher is SLO_FLAG_WATCHER. It marks the entries this process owns,
	// so stale ones can be pruned without touching the agent's config entries.
	flagWatcher = 1 << 0

	// Each watch ends after relistInterval and is followed by a full resync.
	relistInterval = 5 * time.Minute
	retryDelay     = 5 * time.Second
)

// Simplified slo_cfg struct to match BPF side
type sloCfg struct {
	BudgetNs   uint64
	Importance uint32
	Flags      uint32
}

type appliedSLO struct {
	cgID uint64
	cfg  sloCfg
}

type watcher struct {
	client   kubernetes.Interface
	slos     *ebpf.Map
	selector string

	// applied remembers what was written for each pod. By the time a pod's
	// deletion is seen its cgroup is gone and can't be resolved again.
	applied map[types.UID]appliedSLO
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	nodeName := os.Getenv("NODE_NAME")
	if nodeName == "" {
		log.Fatal("NODE_NAME environment variable not set")
	}

	config, err := rest.InClusterConfig()
	if err != nil {
		log.Fatalf("Failed to get in-cluster config: %v", err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Fatalf("Failed to create clientset: %v", err)
	}

	m := openPinnedMap(ctx)
	if m == nil {
		return
	}
	defer m.Close()

	w := &watcher{
		client:   clientset,
		slos:     m,
		selector: fields.OneTermEqualSelector("spec.nodeName", nodeName).String(),
		applied:  make(map[types.UID]appliedSLO),
	}

	log.Printf("Starting K8s watcher for node %s", nodeName)
	for ctx.Err() == nil {
		if err := w.syncAndWatch(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Watch failed, retrying in %s: %v", retryDelay, err)
			sleep(ctx, retryDelay)
		}
	}
}

// openPinnedMap waits for the scheduler container to pin the map. It returns
// nil if ctx ends first.
func openPinnedMap(ctx context.Context) *ebpf.Map {
	for ctx.Err() == nil {
		m, err := ebpf.LoadPinnedMap(PinnedMapPath, nil)
		if err == nil {
			return m
		}
		log.Printf("Waiting for pinned map %s: %v", PinnedMapPath, err)
		sleep(ctx, retryDelay)
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// syncAndWatch lists the node's pods, brings the map in line with them, then
// follows changes from that point. It returns nil when the watch simply ends.
func (w *watcher) syncAndWatch(ctx context.Context) error {
	pods, err := w.client.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: w.selector,
	})
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	w.sync(pods.Items)

	timeout := int64(relistInterval.Seconds())
	stream, err := w.client.CoreV1().Pods("").Watch(ctx, metav1.ListOptions{
		FieldSelector:   w.selector,
		ResourceVersion: pods.ResourceVersion,
		TimeoutSeconds:  &timeout,
	})
	if err != nil {
		return fmt.Errorf("watch pods: %w", err)
	}
	defer stream.Stop()

	for event := range stream.ResultChan() {
		if event.Type == watch.Error {
			return fmt.Errorf("watch pods: %w", apierrors.FromObject(event.Object))
		}
		pod, ok := event.Object.(*corev1.Pod)
		if !ok {
			continue
		}

		switch event.Type {
		case watch.Added, watch.Modified:
			w.reconcileAndLog(pod)
		case watch.Deleted:
			if err := w.remove(pod.UID); err != nil {
				log.Printf("Cleanup failed for pod %s/%s: %v", pod.Namespace, pod.Name, err)
			}
		}
	}
	return nil
}

// sync applies every pod and drops entries for pods that no longer exist,
// including those left in the pinned map by an earlier run of this process.
func (w *watcher) sync(pods []corev1.Pod) {
	live := make(map[types.UID]bool, len(pods))
	for i := range pods {
		live[pods[i].UID] = true
		w.reconcileAndLog(&pods[i])
	}

	for uid := range w.applied {
		if live[uid] {
			continue
		}
		if err := w.remove(uid); err != nil {
			log.Printf("Cleanup failed for pod UID %s: %v", uid, err)
		}
	}

	if err := w.pruneStale(); err != nil {
		log.Printf("Pruning stale SLO entries failed: %v", err)
	}
}

func (w *watcher) pruneStale() error {
	owned := make(map[uint64]bool, len(w.applied))
	for _, a := range w.applied {
		owned[a.cgID] = true
	}

	var (
		cgID  uint64
		cfg   sloCfg
		stale []uint64
	)
	iter := w.slos.Iterate()
	for iter.Next(&cgID, &cfg) {
		if cfg.Flags&flagWatcher != 0 && !owned[cgID] {
			stale = append(stale, cgID)
		}
	}
	errs := []error{iter.Err()}

	for _, id := range stale {
		errs = append(errs, w.deleteEntry(id))
	}
	return errors.Join(errs...)
}

func (w *watcher) reconcileAndLog(pod *corev1.Pod) {
	if err := w.reconcile(pod); err != nil {
		log.Printf("Reconcile failed for pod %s/%s: %v", pod.Namespace, pod.Name, err)
	}
}

func (w *watcher) reconcile(pod *corev1.Pod) error {
	finished := pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
	_, hasBudget := pod.Annotations[AnnotationBudget]
	_, hasImportance := pod.Annotations[AnnotationImportance]
	if finished || (!hasBudget && !hasImportance) {
		return w.remove(pod.UID)
	}

	cfg, err := parseSLO(pod.Annotations)
	if err != nil {
		// Fall back to the default SLO rather than keep an outdated one
		return errors.Join(err, w.remove(pod.UID))
	}

	cgID, err := resolvePodCgroupID(pod)
	if err != nil {
		return fmt.Errorf("resolve cgroup id: %w", err)
	}

	prev, existed := w.applied[pod.UID]
	if existed && prev.cgID != cgID {
		if err := w.remove(pod.UID); err != nil {
			return err
		}
	}
	if err := w.slos.Update(cgID, cfg, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("map update: %w", err)
	}

	next := appliedSLO{cgID: cgID, cfg: cfg}
	w.applied[pod.UID] = next
	if !existed || prev != next {
		log.Printf("Updated SLO for pod %s/%s (cgID=%d): budget=%dms, importance=%d",
			pod.Namespace, pod.Name, cgID, cfg.BudgetNs/1_000_000, cfg.Importance)
	}
	return nil
}

func (w *watcher) remove(uid types.UID) error {
	a, ok := w.applied[uid]
	if !ok {
		return nil
	}
	if err := w.deleteEntry(a.cgID); err != nil {
		return err
	}
	delete(w.applied, uid)
	log.Printf("Removed SLO for pod UID %s (cgID=%d)", uid, a.cgID)
	return nil
}

func (w *watcher) deleteEntry(cgID uint64) error {
	if err := w.slos.Delete(cgID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("map delete: %w", err)
	}
	return nil
}

func parseSLO(annotations map[string]string) (sloCfg, error) {
	budgetMs, err := parseAnnotation(annotations, AnnotationBudget, defaultBudgetMs, minBudgetMs, maxBudgetMs)
	if err != nil {
		return sloCfg{}, err
	}
	importance, err := parseAnnotation(annotations, AnnotationImportance, defaultImportance, minImportance, maxImportance)
	if err != nil {
		return sloCfg{}, err
	}
	return sloCfg{
		BudgetNs:   budgetMs * 1_000_000,
		Importance: uint32(importance),
		Flags:      flagWatcher,
	}, nil
}

func parseAnnotation(annotations map[string]string, name string, def, min, max uint64) (uint64, error) {
	s, ok := annotations[name]
	if !ok {
		return def, nil
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s annotation %q: %w", name, s, err)
	}
	if v < min || v > max {
		return 0, fmt.Errorf("invalid %s annotation %q: must be %d-%d", name, s, min, max)
	}
	return v, nil
}

// podCgroupPaths lists where a pod's cgroup can be, for the systemd and then
// the cgroupfs driver. Guaranteed pods sit directly under kubepods, without a
// QoS level.
func podCgroupPaths(uid types.UID, qos corev1.PodQOSClass) []string {
	raw := string(uid)
	escaped := strings.ReplaceAll(raw, "-", "_")

	if qos == corev1.PodQOSGuaranteed {
		return []string{
			filepath.Join(CgroupRoot, "kubepods.slice", fmt.Sprintf("kubepods-pod%s.slice", escaped)),
			filepath.Join(CgroupRoot, "kubepods", "pod"+raw),
		}
	}

	class := strings.ToLower(string(qos))
	return []string{
		filepath.Join(CgroupRoot, "kubepods.slice",
			fmt.Sprintf("kubepods-%s.slice", class),
			fmt.Sprintf("kubepods-%s-pod%s.slice", class, escaped)),
		filepath.Join(CgroupRoot, "kubepods", class, "pod"+raw),
	}
}

// resolvePodCgroupID finds the 64-bit kernel cgroup ID for a given pod. The
// scheduler applies it to the container cgroups below.
func resolvePodCgroupID(pod *corev1.Pod) (uint64, error) {
	var errs []error
	for _, path := range podCgroupPaths(pod.UID, pod.Status.QOSClass) {
		fh, _, err := unix.NameToHandleAt(unix.AT_FDCWD, path, 0)
		if err != nil {
			errs = append(errs, fmt.Errorf("get handle for %s: %w", path, err))
			continue
		}

		// The first 8 bytes of the handle's data for cgroupv2 is the 64-bit ID
		handleBytes := fh.Bytes()
		if len(handleBytes) < 8 {
			return 0, fmt.Errorf("handle for %s too small for ID: %d", path, len(handleBytes))
		}
		return binary.LittleEndian.Uint64(handleBytes[:8]), nil
	}
	return 0, errors.Join(errs...)
}
