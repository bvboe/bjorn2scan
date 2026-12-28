package scanning

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/bvboe/bjorn2scan/scanner-core/containers"
	"github.com/bvboe/bjorn2scan/scanner-core/database"
	"github.com/bvboe/bjorn2scan/scanner-core/grype"
)

// These tests cover short-lived workloads such as CronJob pods. Pod deletion
// removes the container row synchronously from the informer, while the scan
// job waits in the queue - measured at over five minutes under load. So by the
// time a scan runs, the workload it was queued for may be long gone, and the
// node is then free to garbage-collect the image. That is normal, and must not
// be reported as a scan failure, or a real fault becomes impossible to spot
// among the noise.

// newEphemeralTestDB creates a scratch database for one test.
func newEphemeralTestDB(t *testing.T) (*database.DB, string) {
	t.Helper()

	dbPath := "/tmp/test_ephemeral_" + t.Name() + "_" +
		time.Now().Format("20060102150405.000000") + ".db"

	db, err := database.New(dbPath)
	if err != nil {
		t.Fatalf("failed to create database: %v", err)
	}
	t.Cleanup(func() {
		_ = database.Close(db)
		_ = os.Remove(dbPath)
	})

	return db, dbPath
}

// addTestContainer registers a container, which also creates the image row.
func addTestContainer(t *testing.T, db *database.DB, digest string) containers.Container {
	t.Helper()

	c := containers.Container{
		ID: containers.ContainerID{
			Namespace: "default",
			Pod:       "cronjob-pod",
			Name:      "worker",
		},
		Image: containers.ImageID{
			Reference: "example.com/job:latest",
			Digest:    digest,
		},
		NodeName:         "test-node",
		ContainerRuntime: "containerd",
	}

	if _, err := db.AddContainer(c); err != nil {
		t.Fatalf("failed to add container: %v", err)
	}

	return c
}

// waitForStatus polls until the image reaches want, or fails the test.
func waitForStatus(t *testing.T, db *database.DB, digest string, want database.Status) {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	var got database.Status

	for time.Now().Before(deadline) {
		var err error
		got, err = db.GetImageStatus(digest)
		if err != nil {
			t.Fatalf("failed to read image status: %v", err)
		}
		if got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("image status = %q, want %q", got, want)
}

// TestCountContainersForImage covers the primitive the skip decision rests on.
func TestCountContainersForImage(t *testing.T) {
	db, _ := newEphemeralTestDB(t)
	const digest = "sha256:count0001"

	c := addTestContainer(t, db, digest)

	count, err := db.CountContainersForImage(digest)
	if err != nil {
		t.Fatalf("CountContainersForImage: %v", err)
	}
	if count != 1 {
		t.Errorf("count with a live container = %d, want 1", count)
	}

	if err := db.RemoveContainer(c.ID); err != nil {
		t.Fatalf("failed to remove container: %v", err)
	}

	count, err = db.CountContainersForImage(digest)
	if err != nil {
		t.Fatalf("CountContainersForImage after removal: %v", err)
	}
	if count != 0 {
		t.Errorf("count after the workload exited = %d, want 0", count)
	}

	// An image nobody ever registered must not look like a live workload.
	count, err = db.CountContainersForImage("sha256:neverseen")
	if err != nil {
		t.Fatalf("CountContainersForImage for unknown digest: %v", err)
	}
	if count != 0 {
		t.Errorf("count for an unknown digest = %d, want 0", count)
	}
}

// TestSkipsScanWhenWorkloadAlreadyGone is the common case: the pod exited
// while the job sat in the queue. The scan must not run at all - the result
// would be hidden by the container-anchored views anyway, and cleanup removes
// the image within 24h.
func TestSkipsScanWhenWorkloadAlreadyGone(t *testing.T) {
	db, _ := newEphemeralTestDB(t)
	const digest = "sha256:gone0001"

	c := addTestContainer(t, db, digest)
	if err := db.RemoveContainer(c.ID); err != nil {
		t.Fatalf("failed to remove container: %v", err)
	}

	retrieverCalled := make(chan struct{}, 1)
	retriever := func(_ context.Context, _ containers.ImageID, _ string, _ string) ([]byte, error) {
		retrieverCalled <- struct{}{}
		return nil, nil
	}

	queue := NewJobQueue(db, retriever, grype.Config{}, QueueConfig{MaxDepth: 0})
	defer queue.Shutdown()

	queue.Enqueue(ScanJob{
		Image:            c.Image,
		NodeName:         "test-node",
		ContainerRuntime: "containerd",
	})

	select {
	case <-retrieverCalled:
		t.Fatal("SBOM retriever ran for a workload that had already exited")
	case <-time.After(1 * time.Second):
		// Expected: the job was skipped.
	}

	status, err := db.GetImageStatus(digest)
	if err != nil {
		t.Fatalf("failed to read image status: %v", err)
	}
	if status == database.StatusSBOMFailed {
		t.Error("skipped scan was recorded as sbom_failed; an exited workload is not a failure")
	}
}

// TestRecordsUnavailableWhenWorkloadExitsDuringScan covers the race the skip
// above cannot catch: the container is live at dequeue but the pod exits while
// the SBOM request is in flight, after which the node may garbage-collect the
// image. The outcome belongs in sbom_unavailable, not sbom_failed.
func TestRecordsUnavailableWhenWorkloadExitsDuringScan(t *testing.T) {
	db, _ := newEphemeralTestDB(t)
	const digest = "sha256:race0001"

	c := addTestContainer(t, db, digest)

	// The retriever stands in for a pod that exits mid-request.
	retriever := func(_ context.Context, _ containers.ImageID, _ string, _ string) ([]byte, error) {
		if err := db.RemoveContainer(c.ID); err != nil {
			t.Errorf("failed to remove container mid-scan: %v", err)
		}
		return nil, context.DeadlineExceeded
	}

	queue := NewJobQueue(db, retriever, grype.Config{}, QueueConfig{MaxDepth: 0})
	defer queue.Shutdown()

	queue.Enqueue(ScanJob{
		Image:            c.Image,
		NodeName:         "test-node",
		ContainerRuntime: "containerd",
	})

	waitForStatus(t, db, digest, database.StatusSBOMUnavailable)
}

// TestRecordsFailedWhenWorkloadStillRunning is the regression guard for the
// other half: a scan that fails while the container is alive is a genuine
// fault - a broken containerd connection, for instance - and must keep
// reporting sbom_failed so it stays visible.
func TestRecordsFailedWhenWorkloadStillRunning(t *testing.T) {
	db, _ := newEphemeralTestDB(t)
	const digest = "sha256:live0001"

	c := addTestContainer(t, db, digest)

	retriever := func(_ context.Context, _ containers.ImageID, _ string, _ string) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}

	queue := NewJobQueue(db, retriever, grype.Config{}, QueueConfig{MaxDepth: 0})
	defer queue.Shutdown()

	queue.Enqueue(ScanJob{
		Image:            c.Image,
		NodeName:         "test-node",
		ContainerRuntime: "containerd",
	})

	waitForStatus(t, db, digest, database.StatusSBOMFailed)
}
