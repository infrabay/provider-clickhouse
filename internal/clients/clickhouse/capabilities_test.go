// Copyright 2026 The provider-clickhouse Authors
// SPDX-License-Identifier: Apache-2.0

package clickhouse_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	ch "github.com/infrabay/provider-clickhouse/internal/clients/clickhouse"
	"github.com/infrabay/provider-clickhouse/internal/clients/clickhouse/fake"
	"github.com/infrabay/provider-clickhouse/internal/reason"
)

func TestJWTProbe(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		res     fake.Result
		want    bool
		wantErr bool
	}{
		"Antalya":       {res: fake.Rows([]any{"CreateUserQuery"}), want: true},
		"Upstream26":    {res: fake.Error(fake.Exception(36, "CREATE USER is not supported for JWT"))},
		"Upstream25.3":  {res: fake.Error(fake.Exception(62, "Syntax error"))},
		"OtherFailure":  {res: fake.Error(fake.Exception(497, "denied")), wantErr: true},
		"TransportFail": {res: fake.Error(&ch.TransportError{Category: "dial failed"}), wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			db := fake.NewDB().On(ch.QueryJWTProbe, tc.res)
			got, err := ch.NewCapabilities().JWTUsers(ctx, db)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("JWTUsers() = %t, %v", got, err)
			}
		})
	}
}

func TestCapabilitiesAreCached(t *testing.T) {
	ctx := context.Background()
	db := fake.NewDB().On(ch.QueryPrivilegeExists, fake.Row(uint64(1)))
	c := ch.NewCapabilities()
	for range 3 {
		ok, err := c.DatabaseCommentChange(ctx, db)
		if err != nil || !ok {
			t.Fatalf("DatabaseCommentChange() = %t, %v", ok, err)
		}
	}
	if len(db.Seen) != 1 {
		t.Errorf("probe ran %d times, want 1", len(db.Seen))
	}
	if db.Params[0]["privilege"] != "ALTER MODIFY DATABASE COMMENT" {
		t.Errorf("params = %v", db.Params[0])
	}

	// Failures are not cached.
	db2 := fake.NewDB().On(ch.QueryPrivilegeExists, fake.Error(fake.Exception(497, "denied")))
	c2 := ch.NewCapabilities()
	for range 2 {
		if _, err := c2.DatabaseCommentChange(ctx, db2); !reason.Is(err, reason.PermissionDenied) {
			t.Fatalf("err = %v", err)
		}
	}
	if len(db2.Seen) != 2 {
		t.Errorf("failed probe must be retried, ran %d times", len(db2.Seen))
	}
}

func TestClusterHosts(t *testing.T) {
	ctx := context.Background()
	db := fake.NewDB().OnFunc(ch.QueryClusterHosts, func(p ch.Params) fake.Result {
		if p["cluster"] == "my-cluster" {
			return fake.Row(uint64(2))
		}
		return fake.Row(uint64(0))
	})
	c := ch.NewCapabilities()
	if n, err := c.ClusterHosts(ctx, db, "my-cluster"); err != nil || n != 2 {
		t.Fatalf("ClusterHosts() = %d, %v", n, err)
	}
	if _, err := c.ClusterHosts(ctx, db, "nope"); !reason.Is(err, reason.InvalidConfig) {
		t.Fatalf("unknown cluster: %v", err)
	}
}

func TestAccessStorage(t *testing.T) {
	ctx := context.Background()
	db := fake.NewDB().On(ch.QueryUserDirectories, fake.Rows(
		[]any{"users_xml", "users_xml", `{"path":"\/etc\/clickhouse-server\/users.xml"}`, uint64(1)},
		[]any{"replicated", "replicated", `{"zookeeper_path":"\/clickhouse\/access"}`, uint64(2)},
	))
	got, err := ch.NewCapabilities().AccessStorage(ctx, db)
	if err != nil || got != ch.StorageReplicated {
		t.Fatalf("AccessStorage() = %q, %v", got, err)
	}
	if _, err := ch.FirstWritableDirectory([]ch.UserDirectory{{Type: "users_xml"}}); !reason.Is(err, reason.InvalidConfig) {
		t.Fatalf("no writable directory: %v", err)
	}
	// A read-only local directory never receives new entities.
	got, err = ch.FirstWritableDirectory([]ch.UserDirectory{
		{Name: "ro", Type: ch.StorageLocalDirectory, Params: `{"path":"\/ro\/","readonly":true}`},
		{Name: "rw", Type: ch.StorageMemory, Params: `{}`},
	})
	if err != nil || got != ch.StorageMemory {
		t.Fatalf("FirstWritableDirectory() = %q, %v", got, err)
	}
	// New entities would go to a directory whose name a read-only one
	// shares: they could never be managed (TestStorageReadOnlyAmbiguous).
	if _, err := ch.FirstWritableDirectory([]ch.UserDirectory{
		{Name: "users_xml", Type: ch.StorageUsersXML, Params: `{}`},
		{Name: "local_directory", Type: ch.StorageLocalDirectory, Params: `{"path":"\/var\/lib\/clickhouse\/access\/"}`},
		{Name: "local_directory", Type: ch.StorageLocalDirectory, Params: `{"path":"\/var\/lib\/clickhouse\/access_ro\/","readonly":true}`},
	}); !reason.Is(err, reason.InvalidConfig) || !strings.Contains(err.Error(), "<name>") {
		t.Fatalf("ambiguous writable directory: %v", err)
	}
	got, err = ch.FirstWritableDirectory([]ch.UserDirectory{
		{Name: "users_xml", Type: ch.StorageUsersXML, Params: `{}`},
		{Name: "local_directory", Type: ch.StorageLocalDirectory, Params: `{}`},
		{Name: "local_directory", Type: ch.StorageLocalDirectory, Params: `{"path":"\/var\/lib\/clickhouse\/access2\/"}`},
	})
	if err != nil || got != ch.StorageLocalDirectory {
		t.Fatalf("two writable directories of one name: %q, %v", got, err)
	}
}

// TestStorageReadOnly: an entity's storage is the name of its directory,
// which a configuration may change, for example <users_xml><name>cfg_users
// </name> [verified on 25.3.3]; read-only-ness follows the directory's type
// and its readonly setting.
func TestStorageReadOnly(t *testing.T) {
	ctx := context.Background()
	reads := 0
	dirs := [][]any{
		{"cfg_users", "users_xml", `{"path":"\/etc\/clickhouse-server\/users.xml"}`, uint64(1)},
		{"sql_users", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access\/"}`, uint64(2)},
		{"ro_users", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access_ro\/","readonly":true}`, uint64(3)},
		{"users_xml", "replicated", `{"zookeeper_path":"\/clickhouse\/access"}`, uint64(4)},
		{"ldap", "ldap", `{"server":"ldap"}`, uint64(5)},
		{"odd", "memory", `not json`, uint64(6)},
	}
	db := fake.NewDB().OnFunc(ch.QueryUserDirectories, func(ch.Params) fake.Result {
		reads++
		return fake.Rows(dirs...)
	})
	c := ch.NewCapabilities()
	for storage, want := range map[string]bool{
		"cfg_users": true,  // users.xml under another name
		"sql_users": false, // the SQL directory under another name
		"ro_users":  true,  // <readonly>true</readonly>
		"users_xml": false, // a directory called users_xml is not necessarily one
		"ldap":      true,  // only local_directory, replicated and memory are writable
		"odd":       false, // params that do not parse are not a readonly setting
	} {
		got, err := c.StorageReadOnly(ctx, db, storage)
		if err != nil || got != want {
			t.Errorf("StorageReadOnly(%q) = %t, %v; want %t", storage, got, err, want)
		}
	}
	if reads != 1 {
		t.Errorf("system.user_directories was read %d times; the directories are cached", reads)
	}
	// A name that is not among the cached directories is looked up once
	// more, and an unknown name is read-only.
	if got, err := c.StorageReadOnly(ctx, db, "gone"); err != nil || !got || reads != 2 {
		t.Errorf("StorageReadOnly(unknown) = %t, %v after %d reads; want read-only after one more read", got, err, reads)
	}
	dirs = append(dirs, []any{"new_dir", "local_directory", `{}`, uint64(7)})
	if got, err := c.StorageReadOnly(ctx, db, "new_dir"); err != nil || got {
		t.Errorf("StorageReadOnly(new directory) = %t, %v; want writable after a refresh", got, err)
	}
	denied := fake.NewDB().On(ch.QueryUserDirectories, fake.Error(fake.Exception(ch.CodeAccessDenied, "necessary to have the grant SELECT ON system.user_directories")))
	if _, err := ch.NewCapabilities().StorageReadOnly(ctx, denied, "sql_users"); !reason.Is(err, reason.PermissionDenied) {
		t.Errorf("StorageReadOnly() without the grant = %v, want PermissionDenied", err)
	}
}

// TestStorageReadOnlyAmbiguous: directories may share a name, and an
// entity's storage then does not tell which one holds it, so the name is
// read-only unless every directory of that name is writable [verified on
// every supported version: two local directories without a <name>, the
// second read-only, both report local_directory, and so do a local
// directory and users_xml given the same <name>].
func TestStorageReadOnlyAmbiguous(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		dirs [][]any
		want bool
	}{
		"UnnamedLocalDirectories": {dirs: [][]any{
			{"users_xml", "users_xml", `{"path":"\/etc\/clickhouse-server\/users.xml"}`, uint64(1)},
			{"local_directory", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access\/"}`, uint64(2)},
			{"local_directory", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access_ro\/","readonly":true}`, uint64(3)},
		}, want: true},
		"LocalDirectoryAndUsersXML": {dirs: [][]any{
			{"local_directory", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access\/"}`, uint64(1)},
			{"local_directory", "users_xml", `{"path":"\/etc\/clickhouse-server\/users.xml"}`, uint64(2)},
		}, want: true},
		"WritableDirectories": {dirs: [][]any{
			{"users_xml", "users_xml", `{"path":"\/etc\/clickhouse-server\/users.xml"}`, uint64(1)},
			{"local_directory", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access\/"}`, uint64(2)},
			{"local_directory", "local_directory", `{"path":"\/var\/lib\/clickhouse\/access2\/"}`, uint64(3)},
		}, want: false},
	} {
		t.Run(name, func(t *testing.T) {
			db := fake.NewDB().On(ch.QueryUserDirectories, fake.Rows(tc.dirs...))
			if got, err := ch.NewCapabilities().StorageReadOnly(ctx, db, "local_directory"); err != nil || got != tc.want {
				t.Errorf("StorageReadOnly(local_directory) = %t, %v; want %t", got, err, tc.want)
			}
		})
	}
}

func TestHasSystemColumn(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		versionErr error
		res        fake.Result
		want       bool
		wantErr    reason.Reason
		// probes is how often two calls send the column probe: once when
		// the result is cached, twice when it is not.
		probes int
	}{
		"Present":        {res: fake.Rows(), want: true, probes: 1},
		"Missing":        {res: fake.Error(fake.Exception(47, "Unknown expression identifier `valid_until`")), probes: 1},
		"MissingLegacy":  {res: fake.Error(fake.Exception(16, "There is no column valid_until in table")), probes: 1},
		"NoGrant":        {res: fake.Error(fake.Exception(497, "necessary to have the grant SHOW USERS")), wantErr: reason.PermissionDenied, probes: 2},
		"TransportError": {res: fake.Error(&ch.TransportError{Category: "timeout"}), wantErr: "any", probes: 2},
		"VersionFails":   {versionErr: &ch.TransportError{Category: "timeout"}, res: fake.Rows(), wantErr: "any"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			q := ch.QuerySystemColumnProbe(ch.TableUsers, ch.ColumnValidUntil)
			if q != "SELECT `valid_until` FROM system.`users` LIMIT 0" {
				t.Fatalf("probe = %q", q)
			}
			version := fake.Row("25.3.3.42", "s1")
			if tc.versionErr != nil {
				version = fake.Error(tc.versionErr)
			}
			db := fake.NewDB().On(ch.QueryServerVersion, version).On(q, tc.res)
			c := ch.NewCapabilities()
			for range 2 {
				got, err := c.UsersValidUntil(ctx, db)
				switch {
				case tc.wantErr == "any":
					if err == nil {
						t.Fatal("a transport error must be returned, never 'missing'")
					}
				case tc.wantErr != "":
					if !reason.Is(err, tc.wantErr) {
						t.Fatalf("err = %v, want %s", err, tc.wantErr)
					}
				case err != nil || got != tc.want:
					t.Fatalf("UsersValidUntil() = %t, %v; want %t", got, err, tc.want)
				}
			}
			if n := db.Count(q); n != tc.probes {
				t.Errorf("two calls sent the probe %d times, want %d", n, tc.probes)
			}
		})
	}
}

func TestGrantsColumns(t *testing.T) {
	ctx := context.Background()
	missing := fake.Error(fake.Exception(47, "Unknown expression identifier"))
	for name, tc := range map[string]struct {
		accessObject, isWildcard fake.Result
		wantAO, wantWC           bool
	}{
		"25.3":    {accessObject: missing, isWildcard: missing},
		"25.8":    {accessObject: fake.Rows(), isWildcard: missing, wantAO: true},
		"26.8":    {accessObject: fake.Rows(), isWildcard: fake.Rows(), wantAO: true, wantWC: true},
		"Antalya": {accessObject: fake.Rows(), isWildcard: missing, wantAO: true},
	} {
		t.Run(name, func(t *testing.T) {
			db := fake.NewDB().
				On(ch.QueryServerVersion, fake.Row(name, "s1")).
				On(ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnAccessObject), tc.accessObject).
				On(ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnIsWildcard), tc.isWildcard)
			c := ch.NewCapabilities()
			for range 2 {
				ao, err := c.GrantsAccessObject(ctx, db)
				if err != nil || ao != tc.wantAO {
					t.Fatalf("GrantsAccessObject() = %t, %v", ao, err)
				}
				wc, err := c.GrantsIsWildcard(ctx, db)
				if err != nil || wc != tc.wantWC {
					t.Fatalf("GrantsIsWildcard() = %t, %v", wc, err)
				}
			}
			for _, q := range []string{
				ch.QueryServerVersion,
				ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnAccessObject),
				ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnIsWildcard),
			} {
				if n := db.Count(q); n != 1 {
					t.Errorf("%q ran %d times, want once (cached per client)", q, n)
				}
			}
		})
	}
}

// TestConcurrentProbesShareOneQuery: reconciles that miss the cache while a
// probe runs wait for it and share its result instead of each sending the
// query. On a server without is_wildcard every one of those probes failed
// on the server, up to 9 at once.
func TestConcurrentProbesShareOneQuery(t *testing.T) {
	const callers = 8
	db, isWildcard, release := blockedIsWildcard(t, func(int) fake.Result { return missingIsWildcard })
	c := ch.NewCapabilities()
	primeVersion(t, c, db)
	joined := make(chan struct{}, callers)
	var results []<-chan wildcardResult
	for range callers {
		results = append(results, isWildcardAsync(&waitingCtx{Context: context.Background(), joined: joined}, c, db))
	}
	awaitJoined(t, joined, callers-1)
	release()
	for _, r := range results {
		if r := <-r; r.err != nil || r.present {
			t.Errorf("GrantsIsWildcard() = %t, %v; want false", r.present, r.err)
		}
	}
	if n := db.Count(isWildcard); n != 1 {
		t.Errorf("%d concurrent callers sent the probe %d times, want once", callers, n)
	}
}

// TestColdStartSharesBothProbes: on an empty cache, as after a provider
// start, concurrent callers share one version probe and then one column
// probe. A new leader once sent 9 is_wildcard probes at once.
func TestColdStartSharesBothProbes(t *testing.T) {
	const callers = 9
	gate := make(chan struct{})
	release := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	isWildcard := ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnIsWildcard)
	db := fake.NewDB().
		OnFunc(ch.QueryServerVersion, func(ch.Params) fake.Result {
			<-gate
			return fake.Row("26.6.4.20001.altinityantalya", "s1")
		}).
		On(isWildcard, missingIsWildcard)
	c := ch.NewCapabilities()
	joined := make(chan struct{}, callers)
	var results []<-chan wildcardResult
	for range callers {
		results = append(results, isWildcardAsync(&waitingCtx{Context: context.Background(), joined: joined}, c, db))
	}
	// Every caller but the probing one waits for the version probe; after
	// it, the column probe runs once, whatever the order the callers wake
	// up in, because its result is cached.
	awaitJoined(t, joined, callers-1)
	release()
	for _, r := range results {
		if r := <-r; r.err != nil || r.present {
			t.Errorf("GrantsIsWildcard() = %t, %v; want false", r.present, r.err)
		}
	}
	for _, q := range []string{ch.QueryServerVersion, isWildcard} {
		if n := db.Count(q); n != 1 {
			t.Errorf("%d callers on an empty cache sent %q %d times, want once", callers, q, n)
		}
	}
}

// TestCancelledProbeCaller: a caller whose context ends stops waiting, and
// its failure is never shared: the other callers get the probe's result.
func TestCancelledProbeCaller(t *testing.T) {
	t.Run("Waiting", func(t *testing.T) {
		db, isWildcard, release := blockedIsWildcard(t, func(int) fake.Result { return missingIsWildcard })
		c := ch.NewCapabilities()
		primeVersion(t, c, db)
		first := isWildcardAsync(context.Background(), c, db)
		awaitProbe(t, db, isWildcard, 1)
		ctx, cancel := context.WithCancel(context.Background())
		joined := make(chan struct{}, 1)
		waiting := isWildcardAsync(&waitingCtx{Context: ctx, joined: joined}, c, db)
		awaitJoined(t, joined, 1)

		cancel()
		if r := <-waiting; !errors.Is(r.err, context.Canceled) {
			t.Errorf("the cancelled caller got %v, want its own cancellation", r.err)
		}
		release()
		if r := <-first; r.err != nil || r.present {
			t.Errorf("the probing caller got %t, %v; want false", r.present, r.err)
		}
		if got, err := c.GrantsIsWildcard(context.Background(), db); err != nil || got || db.Count(isWildcard) != 1 {
			t.Errorf("GrantsIsWildcard() = %t, %v after %d probes; want the cached false", got, err, db.Count(isWildcard))
		}
	})

	t.Run("Probing", func(t *testing.T) {
		// The first probe fails the way the driver fails a query whose
		// context ended; the second one runs for the waiting caller.
		db, isWildcard, release := blockedIsWildcard(t, func(n int) fake.Result {
			if n == 1 {
				return fake.Error(&ch.TransportError{Category: "canceled"})
			}
			return missingIsWildcard
		})
		c := ch.NewCapabilities()
		primeVersion(t, c, db)
		ctx, cancel := context.WithCancel(context.Background())
		first := isWildcardAsync(ctx, c, db)
		awaitProbe(t, db, isWildcard, 1)
		joined := make(chan struct{}, 1)
		waiting := isWildcardAsync(&waitingCtx{Context: context.Background(), joined: joined}, c, db)
		awaitJoined(t, joined, 1)

		cancel()
		release()
		if r := <-first; r.err == nil {
			t.Error("the cancelled caller must get its own failure")
		}
		if r := <-waiting; r.err != nil || r.present {
			t.Errorf("the waiting caller got %t, %v; want false from its own probe", r.present, r.err)
		}
		if n := db.Count(isWildcard); n != 2 {
			t.Errorf("the probe ran %d times, want 2", n)
		}
	})

	t.Run("Failing", func(t *testing.T) {
		// A failure that is not the caller's cancellation is shared, and
		// not cached.
		db, isWildcard, release := blockedIsWildcard(t, func(int) fake.Result {
			return fake.Error(fake.Exception(ch.CodeAccessDenied, "necessary to have the grant SELECT ON system.grants"))
		})
		c := ch.NewCapabilities()
		primeVersion(t, c, db)
		first := isWildcardAsync(context.Background(), c, db)
		awaitProbe(t, db, isWildcard, 1)
		joined := make(chan struct{}, 1)
		waiting := isWildcardAsync(&waitingCtx{Context: context.Background(), joined: joined}, c, db)
		awaitJoined(t, joined, 1)

		release()
		for _, r := range []<-chan wildcardResult{first, waiting} {
			if r := <-r; !reason.Is(r.err, reason.PermissionDenied) {
				t.Errorf("err = %v, want PermissionDenied", r.err)
			}
		}
		if n := db.Count(isWildcard); n != 1 {
			t.Errorf("the probe ran %d times, want once", n)
		}
		if _, err := c.GrantsIsWildcard(context.Background(), db); !reason.Is(err, reason.PermissionDenied) || db.Count(isWildcard) != 2 {
			t.Errorf("a failure must not be cached: %v after %d probes", err, db.Count(isWildcard))
		}
	})
}

// TestPanickingProbe: a probe that panics leaves nothing cached or shared,
// and a waiting caller probes again instead of waiting forever.
func TestPanickingProbe(t *testing.T) {
	db, isWildcard, release := blockedIsWildcard(t, func(n int) fake.Result {
		if n == 1 {
			panic("probe failed")
		}
		return missingIsWildcard
	})
	c := ch.NewCapabilities()
	primeVersion(t, c, db)
	recovered := make(chan any, 1)
	go func() {
		defer func() { recovered <- recover() }()
		_, _ = c.GrantsIsWildcard(context.Background(), db)
	}()
	awaitProbe(t, db, isWildcard, 1)
	joined := make(chan struct{}, 1)
	waiting := isWildcardAsync(&waitingCtx{Context: context.Background(), joined: joined}, c, db)
	awaitJoined(t, joined, 1)

	release()
	if p := <-recovered; p == nil {
		t.Error("the panic must reach the probing caller")
	}
	if r := <-waiting; r.err != nil || r.present {
		t.Errorf("the waiting caller got %t, %v; want false from its own probe", r.present, r.err)
	}
	if n := db.Count(isWildcard); n != 2 {
		t.Errorf("the probe ran %d times, want 2", n)
	}
}

var missingIsWildcard = fake.Error(fake.Exception(ch.CodeUnknownIdentifier, "Unknown expression identifier `is_wildcard`"))

type wildcardResult struct {
	present bool
	err     error
}

// isWildcardAsync calls GrantsIsWildcard in a goroutine.
func isWildcardAsync(ctx context.Context, c *ch.Capabilities, db ch.DB) <-chan wildcardResult {
	out := make(chan wildcardResult, 1)
	go func() {
		present, err := c.GrantsIsWildcard(ctx, db)
		out <- wildcardResult{present, err}
	}()
	return out
}

// blockedIsWildcard returns a DB whose is_wildcard probe waits until release
// is called (or the test ends) and then returns result(n) for its n-th run.
func blockedIsWildcard(t *testing.T, result func(n int) fake.Result) (db *fake.DB, isWildcard string, release func()) {
	t.Helper()
	gate := make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	isWildcard = ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnIsWildcard)
	var mu sync.Mutex
	runs := 0
	db = fake.NewDB().
		On(ch.QueryServerVersion, fake.Row("26.6.4.20001.altinityantalya", "s1")).
		On(ch.QuerySystemColumnProbe(ch.TableGrants, ch.ColumnAccessObject), fake.Rows()).
		OnFunc(isWildcard, func(ch.Params) fake.Result {
			<-gate
			mu.Lock()
			defer mu.Unlock()
			runs++
			return result(runs)
		})
	return db, isWildcard, release
}

// primeVersion reads the server version, so that the callers of a test
// wait only for the column probe.
func primeVersion(t *testing.T, c *ch.Capabilities, db *fake.DB) {
	t.Helper()
	if _, err := c.GrantsAccessObject(context.Background(), db); err != nil {
		t.Fatal(err)
	}
}

// waitingCtx sends on joined the first time a caller selects on its Done
// channel. A probe does that only while it waits for another caller's probe
// of the same key. This relies on fake.DB ignoring the context: if it read
// ctx.Done(), the probing caller would report joined too, and the tests
// would no longer prove that the others wait.
type waitingCtx struct {
	context.Context
	joined chan<- struct{}
	once   sync.Once
}

func (c *waitingCtx) Done() <-chan struct{} {
	c.once.Do(func() { c.joined <- struct{}{} })
	return c.Context.Done()
}

// awaitJoined waits until n callers wait for a running probe.
func awaitJoined(t *testing.T, joined <-chan struct{}, n int) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for range n {
		select {
		case <-joined:
		case <-timeout:
			t.Fatal("the callers did not wait for the running probe")
		}
	}
}

// awaitProbe waits until db has received query n times.
func awaitProbe(t *testing.T, db *fake.DB, query string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for db.Count(query) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%q was not sent", query)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPrivileges(t *testing.T) {
	ctx := context.Background()
	db := fake.NewDB().On(ch.QueryPrivileges, fake.Rows(
		[]any{"SELECT", []string{}, "COLUMN", "ALL"},
		[]any{"SHOW USERS", []string{"SHOW CREATE USER"}, "GLOBAL", "SHOW ACCESS"},
		[]any{"NONE", []string{"USAGE", "NO PRIVILEGES"}, "", ""},
	))
	c := ch.NewCapabilities()
	got, err := c.Privileges(ctx, db)
	if err != nil || len(got) != 3 {
		t.Fatalf("Privileges() = %v, %v", got, err)
	}
	if got[1].Name != "SHOW USERS" || got[1].Aliases[0] != "SHOW CREATE USER" || got[1].Level != "GLOBAL" || got[1].Parent != "SHOW ACCESS" {
		t.Errorf("row = %+v", got[1])
	}
	if got[2].Level != "" || got[2].Parent != "" {
		t.Errorf("NULL level and parent must be empty: %+v", got[2])
	}
	if _, err := c.Privileges(ctx, db); err != nil || len(db.Seen) != 1 {
		t.Errorf("the catalogue must be cached: %d queries, %v", len(db.Seen), err)
	}
	empty := fake.NewDB().On(ch.QueryPrivileges, fake.Rows())
	if _, err := ch.NewCapabilities().Privileges(ctx, empty); !reason.Is(err, reason.Internal) {
		t.Errorf("an empty catalogue is an error: %v", err)
	}
}

func TestQueryRow(t *testing.T) {
	ctx := context.Background()
	db := fake.NewDB().On("SELECT 1", fake.Rows()).On("SELECT 2", fake.Rows([]any{uint8(2)}, []any{uint8(3)}))
	var v uint8
	if err := ch.QueryRow(ctx, db, "SELECT 1", nil, &v); err != ch.ErrNoRows {
		t.Fatalf("no rows: %v", err)
	}
	if err := ch.QueryRow(ctx, db, "SELECT 2", nil, &v); err != nil || v != 2 {
		t.Fatalf("first row: %d, %v", v, err)
	}
}
