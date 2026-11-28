// Copyright 2026 The provider-clickhouse Authors
// SPDX-License-Identifier: Apache-2.0

package clickhouse

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// TestTableDenied: a refused read of a system table is remembered for
// CapabilityTTL, like a probe result, so that a grant given later is picked
// up.
func TestTableDenied(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	if c.TableDenied(TableSettingsProfileElements) {
		t.Fatal("nothing was denied yet")
	}
	c.DenyTable(TableSettingsProfileElements)
	if !c.TableDenied(TableSettingsProfileElements) || c.TableDenied(TableGrants) {
		t.Fatal("only the refused table is denied")
	}
	now = now.Add(CapabilityTTL - time.Second)
	if !c.TableDenied(TableSettingsProfileElements) {
		t.Fatal("the refusal is remembered for CapabilityTTL")
	}
	now = now.Add(2 * time.Second)
	if c.TableDenied(TableSettingsProfileElements) {
		t.Fatal("the refusal expires after CapabilityTTL")
	}
}

// TestMissingColumnPinnedToVersion: a missing system table column is
// remembered until the server version changes, because its probe fails on
// the server; a present one is probed again after CapabilityTTL, as before.
func TestMissingColumnPinnedToVersion(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.6.4.20001.altinityantalya", uuid: "s1"}
	check := db.checker(t, c)

	check("first call", false, 1, 1)
	now = now.Add(3 * CapabilityTTL)
	check("same version after the TTL", false, 2, 1)

	// An upgrade is noticed within the TTL and the column probed again.
	db.version, db.present = "26.8.23.6", true
	now = now.Add(CapabilityTTL + time.Second)
	check("after an upgrade", true, 3, 2)
	now = now.Add(CapabilityTTL / 2)
	check("present, within the TTL", true, 3, 2)
	now = now.Add(CapabilityTTL)
	check("present, after the TTL", true, 4, 3)

	// The upgrade dropped the result pinned to 26.6, so a rollback probes
	// again rather than trust a result from before two version changes.
	db.version, db.present = "26.6.4.20001.altinityantalya", false
	now = now.Add(CapabilityTTL + time.Second)
	check("after a rollback", false, 5, 4)
}

// TestColumnProbedAgainOnVersionChange: results are kept per server
// version, so a version change probes a column again at once, also when its
// result is younger than CapabilityTTL.
func TestColumnProbedAgainOnVersionChange(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.8.23.6", uuid: "s1", present: true}
	check := db.checker(t, c)

	check("first call", true, 1, 1)
	// The version is read again while the column result is still fresh, as
	// when the version was cached earlier than the column result.
	now = now.Add(CapabilityTTL / 2)
	c.forget("version")
	db.version, db.present = "26.6.4.20001.altinityantalya", false
	check("after a rollback", false, 2, 2)
}

// TestMissingColumnBehindSeveralServers: once the version probe has seen a
// second server, the version and the column probe may have reached
// different servers, so a missing column expires after CapabilityTTL again.
func TestMissingColumnBehindSeveralServers(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.6.4.20001.altinityantalya", uuid: "s1"}
	check := db.checker(t, c)

	check("first call", false, 1, 1)
	now = now.Add(CapabilityTTL + time.Second)
	check("one server after the TTL", false, 2, 1)
	db.uuid = "s2"
	now = now.Add(CapabilityTTL + time.Second)
	check("a second server", false, 3, 2)
	now = now.Add(CapabilityTTL / 2)
	check("within the TTL", false, 3, 2)
	db.uuid = "s1"
	now = now.Add(CapabilityTTL)
	check("after the TTL", false, 4, 3)
}

// TestWrongMissingColumnExpires: the version and the column probe are
// separate queries, so a column probe can reach a server of another version
// than the cached one, here a server that ran 26.6 only between two version
// probes. The wrong "missing" is kept under 26.8, and MissingColumnTTL
// bounds how long it stays.
func TestWrongMissingColumnExpires(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.8.23.6", uuid: "s1", present: true}
	check := db.checker(t, c)

	check("first call", true, 1, 1)
	// The version is read again before the column result expires.
	now = now.Add(CapabilityTTL / 2)
	c.forget("version")
	check("version read again", true, 2, 1)

	// The column probe runs on 26.6 while 26.8 is still cached.
	db.version, db.present = "26.6.4.20001.altinityantalya", false
	now = now.Add(CapabilityTTL/2 + time.Second)
	check("column probed on 26.6", false, 2, 2)
	pinnedAt := now

	// The server is back on 26.8 before the version is read again, so the
	// version probe sees no change.
	db.version, db.present = "26.8.23.6", true
	now = now.Add(CapabilityTTL)
	check("back on 26.8", false, 3, 2)
	now = pinnedAt.Add(MissingColumnTTL - time.Second)
	check("just before MissingColumnTTL", false, 4, 2)
	now = now.Add(2 * time.Second)
	check("after MissingColumnTTL", true, 4, 3)
}

// TestLateColumnProbeAfterVersionChange: a column probe that finishes after
// the version changed is not cached, but the callers that waited for it get
// its result. Here it reached a 26.6 server while 26.8 was cached, so its
// "missing" is wrong for 26.8 and must not come back when the server returns
// to 26.8.
func TestLateColumnProbeAfterVersionChange(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.8.23.6", uuid: "s1"}
	check := db.checker(t, c)
	finish := db.holdFirstProbe(t, c)
	waiter := db.joinRunningProbe(t, c)

	db.version = "26.6.4.20001.altinityantalya"
	now = now.Add(CapabilityTTL + time.Second)
	check("on 26.6", false, 2, 2)
	if got, err := finish(); err != nil || got {
		t.Fatalf("the late probe = %t, %v; want false", got, err)
	}
	if got, err := waiter(); err != nil || got || db.probes != 2 {
		t.Fatalf("its waiting caller = %t, %v after %d column probes; want the late probe's false after 2",
			got, err, db.probes)
	}
	if v, ok := c.get("column/" + TableGrants + "." + ColumnIsWildcard + "@26.8.23.6"); ok {
		t.Fatalf("the late probe's result %v is cached under 26.8", v)
	}

	db.version, db.present = "26.8.23.6", true
	now = now.Add(CapabilityTTL + time.Second)
	check("back on 26.8", true, 3, 3)
}

// TestLateColumnProbeAfterSameVersion: a version probe that reads the same
// version again does not stop a column probe still running from being
// cached and pinned.
func TestLateColumnProbeAfterSameVersion(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.6.4.20001.altinityantalya", uuid: "s1"}
	check := db.checker(t, c)
	finish := db.holdFirstProbe(t, c)

	now = now.Add(CapabilityTTL + time.Second)
	if v, err := c.serverVersion(context.Background(), db); err != nil || v.name != db.version || db.versions != 2 {
		t.Fatalf("serverVersion() = %q, %v after %d version probes; want %q after 2", v.name, err, db.versions, db.version)
	}
	if got, err := finish(); err != nil || got {
		t.Fatalf("the late probe = %t, %v; want false", got, err)
	}
	check("after the late probe", false, 2, 1)
	now = now.Add(3 * CapabilityTTL)
	check("same version after the TTL", false, 3, 1)
}

// TestLateColumnProbeAfterVersionReturns: as above, but the late probe
// finishes only after the version probe has seen the server back on 26.8
// (26.8 -> 26.6 -> 26.8). Its result is still not cached: it began before
// both changes, so its "missing" may come from 26.6.
func TestLateColumnProbeAfterVersionReturns(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.8.23.6", uuid: "s1"}
	check := db.checker(t, c)
	finish := db.holdFirstProbe(t, c)

	db.version = "26.6.4.20001.altinityantalya"
	now = now.Add(CapabilityTTL + time.Second)
	check("on 26.6", false, 2, 2)

	db.version, db.present = "26.8.23.6", true
	now = now.Add(CapabilityTTL + time.Second)
	if v, err := c.serverVersion(context.Background(), db); err != nil || v.name != db.version {
		t.Fatalf("serverVersion() = %q, %v; want %q", v.name, err, db.version)
	}
	if got, err := finish(); err != nil || got {
		t.Fatalf("the late probe = %t, %v; want false", got, err)
	}
	check("back on 26.8", true, 3, 3)
}

// TestColumnProbeNotSharedAcrossVersionChange: a caller that reads the
// version after it changed back to 26.8 does not wait for the column probe
// that began before the changes, which may have reached 26.6, and that
// probe's late result does not replace the caller's.
func TestColumnProbeNotSharedAcrossVersionChange(t *testing.T) {
	now := time.Now()
	c := NewCapabilities()
	c.now = func() time.Time { return now }
	db := &versionDB{version: "26.8.23.6", uuid: "s1"}
	check := db.checker(t, c)
	finish := db.holdFirstProbe(t, c)

	db.version = "26.6.4.20001.altinityantalya"
	now = now.Add(CapabilityTTL + time.Second)
	check("on 26.6", false, 2, 2)

	// A caller whose context has ended fails at once if it waits for
	// another caller's probe. Its own probes still run, because versionDB
	// ignores the context.
	db.version, db.present = "26.8.23.6", true
	now = now.Add(CapabilityTTL + time.Second)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := c.GrantsIsWildcard(ended, db); err != nil || !got || db.versions != 3 || db.probes != 3 {
		t.Fatalf("back on 26.8: GrantsIsWildcard() = %t, %v after %d version and %d column probes; want true from its own probe after 3 and 3",
			got, err, db.versions, db.probes)
	}
	if got, err := finish(); err != nil || got {
		t.Fatalf("the late probe = %t, %v; want false", got, err)
	}
	check("after the late probe", true, 3, 3)
}

// versionDB answers the version probe with version and uuid and the probe
// of system.grants.is_wildcard with present, and counts both.
type versionDB struct {
	version, uuid    string
	present          bool
	versions, probes int
	// onProbe, if set, runs in the column probe after it has counted itself
	// and read present.
	onProbe func()
}

// holdFirstProbe starts GrantsIsWildcard in a goroutine and returns once its
// column probe has read present. That probe then waits until finish is
// called; finish returns its result. Later probes do not wait.
func (d *versionDB) holdFirstProbe(t *testing.T, c *Capabilities) (finish func() (bool, error)) {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	open := sync.OnceFunc(func() { close(release) })
	t.Cleanup(open)
	first := true
	d.onProbe = func() {
		if first {
			first = false
			close(started)
			<-release
		}
	}
	late := goWildcard(context.Background(), c, d)
	<-started
	return func() (bool, error) {
		open()
		r := <-late
		return r.present, r.err
	}
}

// joinRunningProbe starts GrantsIsWildcard in a goroutine and returns once
// it waits for the column probe that runs, held by holdFirstProbe; result
// returns what it got.
func (d *versionDB) joinRunningProbe(t *testing.T, c *Capabilities) (result func() (bool, error)) {
	t.Helper()
	joined := make(chan struct{})
	done := goWildcard(&joinedCtx{Context: context.Background(), joined: joined}, c, d)
	select {
	case <-joined:
	case r := <-done:
		t.Fatalf("a second caller did not wait for the running probe: GrantsIsWildcard() = %t, %v", r.present, r.err)
	case <-time.After(5 * time.Second):
		t.Fatal("a second caller neither waited for the running probe nor returned")
	}
	return func() (bool, error) {
		r := <-done
		return r.present, r.err
	}
}

type wildcardResult struct {
	present bool
	err     error
}

// goWildcard runs GrantsIsWildcard in a goroutine.
func goWildcard(ctx context.Context, c *Capabilities, db DB) <-chan wildcardResult {
	r := make(chan wildcardResult, 1)
	go func() {
		present, err := c.GrantsIsWildcard(ctx, db)
		r <- wildcardResult{present, err}
	}()
	return r
}

// joinedCtx closes joined the first time its Done is called, which a caller
// of a probe does only while it waits for another caller's probe.
type joinedCtx struct {
	context.Context
	joined chan struct{}
	once   sync.Once
}

func (c *joinedCtx) Done() <-chan struct{} {
	c.once.Do(func() { close(c.joined) })
	return c.Context.Done()
}

// checker returns a check of GrantsIsWildcard against want and the number
// of version and column probes db has received.
func (d *versionDB) checker(t *testing.T, c *Capabilities) func(step string, want bool, versions, probes int) {
	return func(step string, want bool, versions, probes int) {
		t.Helper()
		got, err := c.GrantsIsWildcard(context.Background(), d)
		if err != nil || got != want || d.versions != versions || d.probes != probes {
			t.Fatalf("%s: GrantsIsWildcard() = %t, %v after %d version and %d column probes; want %t after %d and %d",
				step, got, err, d.versions, d.probes, want, versions, probes)
		}
	}
}

func (d *versionDB) Exec(context.Context, string) error { return errors.New("unexpected statement") }

func (d *versionDB) Query(_ context.Context, q string, _ Params, fn func(Row) error) error {
	switch q {
	case QueryServerVersion:
		d.versions++
		return fn(stringRow{d.version, d.uuid})
	case QuerySystemColumnProbe(TableGrants, ColumnIsWildcard):
		d.probes++
		present := d.present
		if d.onProbe != nil {
			d.onProbe()
		}
		if present {
			return nil
		}
		return &ServerError{Code: CodeUnknownIdentifier, Message: "Unknown expression identifier `is_wildcard`"}
	}
	return fmt.Errorf("unexpected query %q", q)
}

type stringRow []string

func (r stringRow) Scan(dest ...any) error {
	if len(dest) != len(r) {
		return fmt.Errorf("scan of %d columns into %d destinations", len(r), len(dest))
	}
	for i, d := range dest {
		p, ok := d.(*string)
		if !ok {
			return fmt.Errorf("cannot scan a string into %T", d)
		}
		*p = r[i]
	}
	return nil
}
