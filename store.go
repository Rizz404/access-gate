package main

import (
	"database/sql"
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const entriesCols = `(
	id         INTEGER PRIMARY KEY,
	site_id    INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
	cidr       TEXT NOT NULL,
	label      TEXT NOT NULL DEFAULT '',
	expires_at INTEGER,
	created_at INTEGER NOT NULL,
	path       TEXT NOT NULL DEFAULT '/',
	UNIQUE(site_id, cidr, path)
)`

const schema = `
CREATE TABLE IF NOT EXISTS sites (
	id      INTEGER PRIMARY KEY,
	name    TEXT NOT NULL UNIQUE,
	enabled INTEGER NOT NULL DEFAULT 1,
	upstream TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS entries ` + entriesCols + `;
CREATE TABLE IF NOT EXISTS denied (
	id   INTEGER PRIMARY KEY,
	ts   INTEGER NOT NULL,
	site TEXT NOT NULL,
	ip   TEXT NOT NULL
);`

type Site struct {
	ID       int64
	Name     string
	Enabled  bool
	Upstream string // proxy mode target (http://host:port); empty = /auth mode only
}

type Entry struct {
	ID        int64
	CIDR      string
	Path      string
	Label     string
	ExpiresAt *time.Time
}

type Denied struct {
	TS   time.Time
	Site string
	IP   string
}

type Store struct{ db *sql.DB }

func OpenStore(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	// migrate DBs created before proxy mode existed; "duplicate column" means already migrated.
	if _, err := db.Exec(`ALTER TABLE sites ADD COLUMN upstream TEXT NOT NULL DEFAULT ''`); err != nil &&
		!strings.Contains(err.Error(), "duplicate column") {
		db.Close()
		return nil, err
	}
	if err := migrateEntryPath(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// migrateEntryPath adds entries.path to DBs created before path rules. The UNIQUE constraint
// changes too, which SQLite can only do by rebuilding the table; existing entries become "/".
func migrateEntryPath(db *sql.DB) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('entries') WHERE name='path'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`CREATE TABLE entries_new ` + entriesCols,
		`INSERT INTO entries_new(id, site_id, cidr, label, expires_at, created_at)
			SELECT id, site_id, cidr, label, expires_at, created_at FROM entries`,
		`DROP TABLE entries`,
		`ALTER TABLE entries_new RENAME TO entries`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error { return s.db.Close() }

// AddSite creates a site; upstream is optional and only needed for proxy mode.
func (s *Store) AddSite(name, upstream string) error {
	if name == "" {
		return errors.New("nama situs kosong")
	}
	if upstream != "" {
		u, err := url.Parse(upstream)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("upstream harus berupa URL http(s)://host[:port]")
		}
	}
	_, err := s.db.Exec(`INSERT INTO sites(name, upstream) VALUES(?,?)`, name, upstream)
	return err
}

// Upstream returns the proxy target of an enabled site ("" if unknown, disabled, or not set).
func (s *Store) Upstream(site string) (string, error) {
	var u string
	err := s.db.QueryRow(`SELECT upstream FROM sites WHERE name=? AND enabled=1`, site).Scan(&u)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return u, err
}

func (s *Store) DeleteSite(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	return err
}

func (s *Store) SetSiteEnabled(id int64, enabled bool) error {
	_, err := s.db.Exec(`UPDATE sites SET enabled=? WHERE id=?`, enabled, id)
	return err
}

func (s *Store) ListSites() ([]Site, error) {
	rows, err := s.db.Query(`SELECT id, name, enabled, upstream FROM sites ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var x Site
		if err := rows.Scan(&x.ID, &x.Name, &x.Enabled, &x.Upstream); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// AddEntry stores a normalized CIDR for a path prefix ("" = "/"); re-adding an existing
// CIDR+path refreshes label and expiry.
func (s *Store) AddEntry(siteID int64, cidr, label, path string, expires *time.Time) error {
	p, err := ParseCIDR(cidr)
	if err != nil {
		return err
	}
	rp, err := ParseRulePath(path)
	if err != nil {
		return err
	}
	var exp any
	if expires != nil {
		exp = expires.Unix()
	}
	_, err = s.db.Exec(`INSERT INTO entries(site_id, cidr, label, path, expires_at, created_at) VALUES(?,?,?,?,?,?)
		ON CONFLICT(site_id, cidr, path) DO UPDATE SET label=excluded.label, expires_at=excluded.expires_at`,
		siteID, p.String(), label, rp, exp, time.Now().Unix())
	return err
}

func (s *Store) DeleteEntry(id int64) error {
	_, err := s.db.Exec(`DELETE FROM entries WHERE id=?`, id)
	return err
}

func (s *Store) ListEntries(siteID int64) ([]Entry, error) {
	rows, err := s.db.Query(`SELECT id, cidr, path, label, expires_at FROM entries WHERE site_id=? ORDER BY path, id`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var exp sql.NullInt64
		if err := rows.Scan(&e.ID, &e.CIDR, &e.Path, &e.Label, &exp); err != nil {
			return nil, err
		}
		if exp.Valid {
			t := time.Unix(exp.Int64, 0)
			e.ExpiresAt = &t
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// rules returns all entries of an enabled site, expired ones included: an expired /admin entry
// must keep /admin protected instead of letting it fall back to the "/" rule.
// Unknown or disabled site -> none.
// shortcut: queries SQLite on every call (no cache), upgrade if /auth latency or load matters.
func (s *Store) rules(site string) ([]rule, error) {
	rows, err := s.db.Query(`SELECT e.cidr, e.path, COALESCE(e.expires_at, 0) FROM entries e
		JOIN sites st ON st.id=e.site_id WHERE st.name=? AND st.enabled=1`, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rule
	for rows.Next() {
		var c string
		var r rule
		if err := rows.Scan(&c, &r.path, &r.expires); err != nil {
			return nil, err
		}
		if r.prefix, err = netip.ParsePrefix(c); err == nil {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

const deniedKeep = 200

func (s *Store) LogDenied(site, ip string, now time.Time) error {
	if _, err := s.db.Exec(`INSERT INTO denied(ts, site, ip) VALUES(?,?,?)`, now.Unix(), site, ip); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM denied WHERE id <= (SELECT MAX(id) FROM denied) - ?`, deniedKeep)
	return err
}

func (s *Store) RecentDenied(n int) ([]Denied, error) {
	rows, err := s.db.Query(`SELECT ts, site, ip FROM denied ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Denied
	for rows.Next() {
		var d Denied
		var ts int64
		if err := rows.Scan(&ts, &d.Site, &d.IP); err != nil {
			return nil, err
		}
		d.TS = time.Unix(ts, 0)
		out = append(out, d)
	}
	return out, rows.Err()
}
