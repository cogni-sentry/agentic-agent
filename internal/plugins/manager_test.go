package plugins

import (
	"errors"
	"testing"
)

type testController struct {
	enabled bool
}

func (c *testController) Snapshot() Snapshot {
	return Snapshot{Name: "test", Enabled: c.enabled, Running: c.enabled, State: "ready"}
}

func (c *testController) SetEnabled(enabled bool) error {
	c.enabled = enabled
	return nil
}

func TestManagerListsAndControlsPlugins(t *testing.T) {
	manager := NewManager()
	controller := &testController{}
	manager.Register("test", controller)
	if snapshots := manager.Snapshots(); len(snapshots) != 1 || snapshots[0].Name != "test" {
		t.Fatalf("snapshots = %#v", snapshots)
	}
	if err := manager.SetEnabled("test", true); err != nil {
		t.Fatal(err)
	}
	if !manager.Snapshots()[0].Enabled {
		t.Fatal("plugin was not enabled")
	}
	if err := manager.SetEnabled("missing", true); !errors.Is(err, ErrUnknownPlugin) {
		t.Fatalf("error = %v", err)
	}
}

func TestManagerAliasControlsWithoutListingDuplicate(t *testing.T) {
	manager := NewManager()
	controller := &testController{enabled: false}
	manager.Register("runtime_capture", controller)
	manager.RegisterAlias("adr", "runtime_capture")
	manager.RegisterAlias("sysmon", "runtime_capture")
	if snaps := manager.Snapshots(); len(snaps) != 1 || snaps[0].Name != "test" {
		t.Fatalf("snapshots = %#v", snaps)
	}
	if err := manager.SetEnabled("adr", true); err != nil || !controller.enabled {
		t.Fatalf("alias enable err=%v enabled=%v", err, controller.enabled)
	}
	if err := manager.SetEnabled("sysmon", false); err != nil || controller.enabled {
		t.Fatalf("second alias disable err=%v enabled=%v", err, controller.enabled)
	}
}
