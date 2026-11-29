package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"
)

const auditKeep = 5000

type Audit struct {
	TS     time.Time
	Actor  string // "admin" or "token:<name>"
	IP     string
	Action string
	Detail string
}

func (s *Store) LogAudit(a Audit) error {
	if _, err := s.db.Exec(`INSERT INTO audit(ts, actor, ip, action, detail) VALUES(?,?,?,?,?)`,
		a.TS.Unix(), a.Actor, a.IP, a.Action, a.Detail); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?`, auditKeep)
	return err
}

func (s *Store) RecentAudit(n int) ([]Audit, error) {
	rows, err := s.db.Query(`SELECT ts, actor, ip, action, detail FROM audit ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Audit
	for rows.Next() {
		var a Audit
		var ts int64
		if err := rows.Scan(&ts, &a.Actor, &a.IP, &a.Action, &a.Detail); err != nil {
			return nil, err
		}
		a.TS = time.Unix(ts, 0)
		out = append(out, a)
	}
	return out, rows.Err()
}

// describeSite and describeEntry turn ids into readable audit details; they must run before
// a delete, while the row still exists.
func (s *Store) describeSite(id int64) string {
	var name string
	if err := s.db.QueryRow(`SELECT name FROM sites WHERE id=?`, id).Scan(&name); err != nil {
		return fmt.Sprintf("site #%d", id)
	}
	return name
}

func (s *Store) describeEntry(id int64) string {
	var site, cidr, path string
	err := s.db.QueryRow(`SELECT st.name, e.cidr, e.path FROM entries e JOIN sites st ON st.id=e.site_id
		WHERE e.id=?`, id).Scan(&site, &cidr, &path)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		return fmt.Sprintf("entry #%d", id)
	}
	return site + " " + cidr + " " + path
}

// audit records a change; a failed audit write is logged but never blocks the change itself,
// because the change already happened and refusing to report it would hide it further.
func (a *App) audit(actor, ip, action, detail string) {
	if err := a.Store.LogAudit(Audit{TS: a.now(), Actor: actor, IP: ip, Action: action, Detail: detail}); err != nil {
		log.Printf("audit: %v (%s %s %s)", err, actor, action, detail)
	}
}
