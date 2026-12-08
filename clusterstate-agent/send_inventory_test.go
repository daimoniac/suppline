package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// suppline rejects a whole inventory with 400 when one image lists more than
// maxWorkloadsPerImage workloads, which left a cluster stale. The agent sends
// at most that many.
func TestSendInventoryCapsWorkloadsPerImage(t *testing.T) {
	var received clusterInventoryRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode payload: %v", err)
		}
	}))
	defer server.Close()

	workloads := make([]string, maxWorkloadsPerImage+50)
	for i := range workloads {
		workloads[i] = fmt.Sprintf("Pod/runner-%03d", i)
	}
	images := []clusterImageInput{
		{Namespace: "ci", ImageRef: "registry.gitlab.com/gitlab-org/gitlab-runner/gitlab-runner-helper", Tag: "v18.6.0", Workloads: workloads},
		{Namespace: "ci", ImageRef: "docker.io/library/alpine", Tag: "3.23", Workloads: []string{"Pod/runner-000"}},
	}

	if err := sendInventory(context.Background(), server.URL, "internal1", "", false, images, testLogger()); err != nil {
		t.Fatalf("sendInventory: %v", err)
	}

	if len(received.Images) != 2 {
		t.Fatalf("received %d images, want 2", len(received.Images))
	}
	if got := len(received.Images[0].Workloads); got != maxWorkloadsPerImage {
		t.Fatalf("sent %d workloads, want %d", got, maxWorkloadsPerImage)
	}
	if got := received.Images[1].Workloads; len(got) != 1 {
		t.Fatalf("image under the cap sent workloads %v, want it unchanged", got)
	}
	if len(images[0].Workloads) != maxWorkloadsPerImage+50 {
		t.Fatal("sendInventory must not cut the caller's workloads")
	}
}

// The agent logged only "400 Bad Request"; suppline's reason is in the body.
func TestSendInventoryErrorIncludesResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"namespace is required for each image"}` + "\n"))
	}))
	defer server.Close()

	images := []clusterImageInput{{Namespace: "ci", ImageRef: "docker.io/library/alpine", Tag: "3.23"}}
	err := sendInventory(context.Background(), server.URL, "internal1", "", false, images, testLogger())
	if err == nil {
		t.Fatal("sendInventory succeeded on 400")
	}
	if !strings.Contains(err.Error(), "namespace is required for each image") {
		t.Fatalf("error %q does not carry the response body", err)
	}
}
