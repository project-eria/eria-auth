package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/project-eria/go-wot/auth"
)

// --- Profiles ---

// Profile is a person (§2.1): level 0 signs in with a passphrase, levels 1 to
// 8 with a 4-digit PIN.
type Profile struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	Level int    `json:"level"`
}

func (s *Service) checkSecret(level int, secret string) error {
	if level == 0 {
		return checkPassphrase(secret)
	}
	return checkPIN(secret)
}

func (s *Service) CreateProfile(name string, level int, secret string) (Profile, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || level < 0 || level > 8 {
		return Profile{}, ErrInvalid
	}
	if err := s.checkSecret(level, secret); err != nil {
		return Profile{}, err
	}
	res, err := s.store.db.Exec(`INSERT INTO profiles (name, level, secret) VALUES (?, ?, ?)`,
		name, level, s.hasher.hash(secret))
	if err != nil {
		return Profile{}, ErrInvalid
	}
	id, _ := res.LastInsertId()
	s.store.log("profile.create", fmt.Sprintf("%d %s level %d", id, name, level))
	return Profile{id, name, level}, nil
}

func (s *Service) Profiles() ([]Profile, error) {
	rows, err := s.store.db.Query(`SELECT id, name, level FROM profiles ORDER BY level, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Profile{}
	for rows.Next() {
		var p Profile
		rows.Scan(&p.ID, &p.Name, &p.Level)
		list = append(list, p)
	}
	return list, rows.Err()
}

func (s *Service) profile(id int64) (Profile, string, error) {
	var p Profile
	var secret string
	err := s.store.db.QueryRow(`SELECT id, name, level, secret FROM profiles WHERE id = ?`, id).
		Scan(&p.ID, &p.Name, &p.Level, &secret)
	if err != nil {
		return p, "", ErrNotFound
	}
	return p, secret, nil
}

// UpdateProfile changes the name, level or secret; a new secret is checked
// against the level the profile ends with. Its sessions end.
func (s *Service) UpdateProfile(id int64, name *string, level *int, secret *string) error {
	p, _, err := s.profile(id)
	if err != nil {
		return err
	}
	if name != nil {
		p.Name = strings.TrimSpace(*name)
	}
	if level != nil {
		if (p.Level == 0) != (*level == 0) && secret == nil {
			return Invalid("a new secret is required when entering or leaving level 0")
		}
		p.Level = *level
	}
	if p.Name == "" || len(p.Name) > 64 || p.Level < 0 || p.Level > 8 {
		return ErrInvalid
	}
	if _, err := s.store.db.Exec(`UPDATE profiles SET name = ?, level = ? WHERE id = ?`, p.Name, p.Level, id); err != nil {
		return ErrInvalid
	}
	if secret != nil {
		if err := s.checkSecret(p.Level, *secret); err != nil {
			return err
		}
		s.store.db.Exec(`UPDATE profiles SET secret = ? WHERE id = ?`, s.hasher.hash(*secret), id)
	}
	s.store.db.Exec(`DELETE FROM sessions WHERE profile = ?`, id)
	s.revokeOlder(fmt.Sprintf("sub:profil:%d", id))
	s.store.log("profile.update", fmt.Sprint(id))
	return nil
}

func (s *Service) DeleteProfile(id int64) error {
	res, err := s.store.db.Exec(`DELETE FROM profiles WHERE id = ?`, id)
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	s.revoke(fmt.Sprintf("sub:profil:%d", id))
	s.store.log("profile.delete", fmt.Sprint(id))
	return nil
}

// --- Secret attempts, one counter per terminal (§3.3) ---

// tryTerminal refuses while the terminal waits after failures, and forgets
// the failures after 24 h without one.
func (s *Service) tryTerminal(t Terminal) error {
	var failures int
	var until, last int64
	s.store.db.QueryRow(`SELECT pin_failures, pin_until, pin_last FROM terminals WHERE id = ?`, t.ID).
		Scan(&failures, &until, &last)
	now := s.now()
	if failures > 0 && now.Sub(time.Unix(last, 0)) >= 24*time.Hour {
		s.store.db.Exec(`UPDATE terminals SET pin_failures = 0, pin_until = 0 WHERE id = ?`, t.ID)
		return nil
	}
	if wait := time.Unix(until, 0).Sub(now); wait > 0 {
		return &RetryError{wait.Round(time.Second)}
	}
	return nil
}

// freeTries wrong secrets in a row cost nothing; then the terminal waits.
const freeTries = 3

// failTerminal counts a wrong secret: from the third one in a row, the wait
// doubles from 1 min to 1 h. The profile is never locked.
func (s *Service) failTerminal(t Terminal) error {
	var failures int
	s.store.db.QueryRow(`SELECT pin_failures FROM terminals WHERE id = ?`, t.ID).Scan(&failures)
	failures++
	wait := time.Duration(0)
	if failures >= freeTries {
		wait = min(time.Minute<<min(failures-freeTries, 6), time.Hour)
	}
	now := s.now()
	s.store.db.Exec(`UPDATE terminals SET pin_failures = ?, pin_until = ?, pin_last = ? WHERE id = ?`,
		failures, now.Add(wait).Unix(), now.Unix(), t.ID)
	s.store.record(Entry{Type: "secret.fail", Object: "term:" + t.ID, Result: "denied", Reason: "pin",
		Detail: fmt.Sprintf("failure %d", failures)})
	s.store.changed()
	if failures == 5 {
		s.notify("5 échecs de PIN : " + t.Name)
	}
	if wait == 0 {
		return ErrDenied // a wrong secret, tried again at once
	}
	return &RetryError{wait}
}

func (s *Service) passTerminal(t Terminal) {
	s.store.db.Exec(`UPDATE terminals SET pin_failures = 0, pin_until = 0 WHERE id = ?`, t.ID)
}

// ResetCounter is the admin's manual reset of a terminal's counter.
func (s *Service) ResetCounter(id string) error {
	t, err := s.terminal(id)
	if err != nil {
		return err
	}
	s.passTerminal(t)
	s.store.log("secret.reset", id)
	return nil
}

// --- Sessions (§3.1, §3.2) ---

type Session struct {
	ID    string `json:"session"`
	Token string `json:"token"`
}

// OpenSession signs a person in on a fixed screen or a computer: identity
// proof of the terminal, then profile and PIN.
func (s *Service) OpenSession(p Proof, profileID int64, pin string, out bool) (Session, error) {
	t, err := s.activeTerminal(p, domainSession, fmt.Sprint(profileID))
	if err != nil {
		return Session{}, err
	}
	if t.Type == "phone" {
		return Session{}, ErrDenied // a phone signs in with its bio key
	}
	if err := s.tryTerminal(t); err != nil {
		return Session{}, err
	}
	prof, secret, err := s.profile(profileID)
	if err != nil || prof.Level == 0 || !s.hasher.check(pin, secret) {
		return Session{}, s.failTerminal(t)
	}
	s.passTerminal(t)
	return s.startSession(t, prof, false, out)
}

// OpenBioSession signs the owner of a phone in with its bio key (§2.5).
func (s *Service) OpenBioSession(p Proof, out bool) (Session, error) {
	k, err := s.prove(p, "bio", domainSession, "")
	if err != nil {
		return Session{}, err
	}
	t, err := s.terminal(k.terminal)
	if err != nil || t.Status != "active" || t.Owner == 0 {
		return Session{}, ErrDenied
	}
	prof, _, err := s.profile(t.Owner)
	if err != nil || prof.Level == 0 {
		return Session{}, ErrDenied
	}
	return s.startSession(t, prof, false, out)
}

func (s *Service) startSession(t Terminal, p Profile, admin bool, out bool) (Session, error) {
	id := randomID()
	now := s.now().Unix()
	if _, err := s.store.db.Exec(`INSERT INTO sessions (id, terminal, profile, admin, opened, gesture)
		VALUES (?, ?, ?, ?, ?, ?)`, id, t.ID, p.ID, admin, now, now); err != nil {
		return Session{}, err
	}
	tok, c, err := s.issue(t, &p, out, tokenTTL, id)
	if err != nil {
		return Session{}, err
	}
	keep := keepShort // a session that may confirm, or of level 0 or 1, a year (§4.5)
	if *c.Lvl <= 1 || s.grantsConfirmable(c.Grants) {
		keep = keepLong
	}
	s.store.record(Entry{Type: "session.open", Subject: fmt.Sprintf("profil:%d", p.ID), Object: "term:" + t.ID,
		Jti: c.Jti, Keep: keep, Detail: fmt.Sprintf("session %s zone %s out %t lvl %d admin %t grants %s",
			id, c.Zone, out, *c.Lvl, admin, strings.Join(c.Grants, " "))})
	s.store.changed()
	return Session{id, tok}, nil
}

// closeSession ends a session, journaled with why: end (signed out), idle,
// max (2 h), out (an admin session through the outer relay).
func (s *Service) closeSession(sessionID, reason string) {
	var term string
	var profile int64
	if s.store.db.QueryRow(`DELETE FROM sessions WHERE id = ? RETURNING terminal, profile`, sessionID).Scan(&term, &profile) != nil {
		return
	}
	s.store.record(Entry{Type: "session.close", Subject: fmt.Sprintf("profil:%d", profile), Object: "term:" + term,
		Reason: reason, Detail: "session " + sessionID})
}

// Renew issues a fresh token for an open session, on an identity proof
// (§3.1 step 5). A gesture pushes back the inactivity limit.
func (s *Service) Renew(sessionID string, p Proof, gesture bool, out bool) (Session, error) {
	t, err := s.activeTerminal(p, domainRenew, sessionID)
	if err != nil {
		return Session{}, err
	}
	var profileID, opened, last int64
	var admin bool
	err = s.store.db.QueryRow(`SELECT profile, admin, opened, gesture FROM sessions WHERE id = ? AND terminal = ?`,
		sessionID, t.ID).Scan(&profileID, &admin, &opened, &last)
	if err != nil {
		return Session{}, ErrDenied
	}
	idle := inactivity[t.Type]
	if admin {
		idle = adminInactivity
		if s.devAdmin {
			idle = devAdminInactivity
		}
	}
	now := s.now()
	max := sessionMax
	if admin && s.devAdmin {
		max = devSessionMax
	}
	if reason := closing(now, last, opened, idle, max, admin && out); reason != "" {
		s.closeSession(sessionID, reason)
		return Session{}, ErrDenied
	}
	if gesture {
		s.store.db.Exec(`UPDATE sessions SET gesture = ? WHERE id = ?`, now.Unix(), sessionID)
	}
	prof, _, err := s.profile(profileID)
	if err != nil {
		return Session{}, ErrDenied
	}
	tok, _, err := s.issue(t, &prof, out, tokenTTL, sessionID)
	return Session{sessionID, tok}, err
}

// closing tells why a session must close now, "" while it lasts.
func closing(now time.Time, gesture, opened int64, idle, max time.Duration, outAdmin bool) string {
	switch {
	case outAdmin:
		return "out"
	case now.Sub(time.Unix(opened, 0)) > max:
		return "max"
	case now.Sub(time.Unix(gesture, 0)) > idle:
		return "idle"
	}
	return ""
}

func (s *Service) EndSession(sessionID string) { s.closeSession(sessionID, "end") }

// --- Admin session (§3.5): passphrase, then a validator's signature ---

type AdminRequest struct {
	ID       string `json:"request"`
	Terminal string `json:"terminal"` // name, shown by the validator
}

// AdminOpen checks the level 0 passphrase typed on a computer and opens a
// request that a validator key must sign. Never through the outer relay.
func (s *Service) AdminOpen(p Proof, passphrase string, out bool) (AdminRequest, error) {
	t, err := s.activeTerminal(p, domainAdminOpen, "")
	if err != nil || out || t.Type != "computer" {
		return AdminRequest{}, ErrDenied
	}
	if err := s.tryTerminal(t); err != nil {
		return AdminRequest{}, err
	}
	rows, err := s.store.db.Query(`SELECT id, secret FROM profiles WHERE level = 0`)
	if err != nil {
		return AdminRequest{}, err
	}
	var profileID int64
	for rows.Next() {
		var id int64
		var secret string
		rows.Scan(&id, &secret)
		if profileID == 0 && s.hasher.check(passphrase, secret) {
			profileID = id
		}
	}
	rows.Close()
	if profileID == 0 {
		return AdminRequest{}, s.failTerminal(t)
	}
	s.passTerminal(t)
	id := randomID()
	s.store.db.Exec(`INSERT INTO admin_requests (id, terminal, profile, expires) VALUES (?, ?, ?, ?)`,
		id, t.ID, profileID, s.now().Add(adminRequestTTL).Unix())
	s.store.log("admin.request", t.ID)
	return AdminRequest{id, t.Name}, nil
}

// AdminValidate is the validator's signature on a request: the YubiKey on
// the computer, or the bio key of the admin's phone (Face ID). Never from
// outside the house (§3.5).
func (s *Service) AdminValidate(requestID string, p Proof, out bool) error {
	if out {
		return ErrDenied
	}
	k, err := s.prove(p, "validator", domainValidate, requestID)
	if err != nil {
		return err
	}
	res, err := s.store.db.Exec(`UPDATE admin_requests SET validated = ? WHERE id = ? AND expires > ? AND validated = ''`,
		k.pub.KID(), requestID, s.now().Unix())
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return ErrDenied
	}
	s.store.log("admin.validate", requestID+" by "+k.pub.KID())
	return nil
}

// AdminSession turns a validated request into an admin session, on the
// identity proof of the terminal that asked.
func (s *Service) AdminSession(requestID string, p Proof, out bool) (Session, error) {
	t, err := s.activeTerminal(p, domainAdminOpen, requestID)
	if err != nil || out {
		return Session{}, ErrDenied
	}
	var profileID int64
	err = s.store.db.QueryRow(`DELETE FROM admin_requests WHERE id = ? AND terminal = ? AND expires > ? AND validated != ''
		RETURNING profile`, requestID, t.ID, s.now().Unix()).Scan(&profileID)
	if err != nil {
		return Session{}, ErrDenied
	}
	prof, _, err := s.profile(profileID)
	if err != nil || prof.Level != 0 {
		return Session{}, ErrDenied
	}
	s.notify("Session admin ouverte : " + t.Name)
	return s.startSession(t, prof, true, false)
}

// Validation is an admin request waiting for a validator, as the admin's
// phone shows it: the computer that asks, and until when.
type Validation struct {
	Request string `json:"request"`
	Kind    string `json:"kind"` // admin-session, order
	Origin  string `json:"origin"`
	Expires int64  `json:"expires"`
	// An order to the coordinator: the phone signs challenge ‖ verb ‖ facts.
	Challenge string `json:"challenge,omitempty"`
	Verb      string `json:"verb,omitempty"`
	Facts     string `json:"facts,omitempty"`
}

// Validations lists, for a validator phone (its identity proof, no Face ID
// yet), the admin requests it may sign. Never from outside the house.
func (s *Service) Validations(p Proof, out bool) ([]Validation, error) {
	t, err := s.activeTerminal(p, domainPending, "")
	if err != nil || out || t.Type != "phone" || !t.Validator {
		return nil, ErrDenied
	}
	rows, err := s.store.db.Query(`SELECT r.id, t.name, r.expires FROM admin_requests r JOIN terminals t ON t.id = r.terminal
		WHERE r.validated = '' AND r.expires > ? ORDER BY r.expires`, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []Validation{}
	for rows.Next() {
		v := Validation{Kind: "admin-session"}
		rows.Scan(&v.Request, &v.Origin, &v.Expires)
		list = append(list, v)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepOrders()
	for _, o := range s.orders {
		if o.sig == nil {
			list = append(list, o.Validation)
		}
	}
	return list, nil
}

// --- Orders to the coordinator (§3.5) ---

// pendingOrder is an order the coordinator asked to validate, carried to the
// admin's phone. auth only carries it: the coordinator checks the signature with
// its own registry of admin keys, never through auth.
type pendingOrder struct {
	Validation
	terminal string // the computer that asked, the only one to get the signature
	kid      string
	sig      []byte
}

const maxOrders = 8

var (
	// The coordinator's challenge (32 bytes, base64url) and its verbs: a message
	// that can never read as one of auth's proofs (challenge ‖ "eria-…").
	orderChallenge = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	orderVerb      = regexp.MustCompile(`^[a-z][A-Za-z]{2,40}$`)
)

type OrderIn struct {
	Challenge string `json:"challenge"`
	Verb      string `json:"verb"`
	Facts     string `json:"facts"`
}

// sweepOrders drops the expired orders; s.mu held.
func (s *Service) sweepOrders() {
	now := s.now().Unix()
	for id, o := range s.orders {
		if o.Expires <= now {
			delete(s.orders, id)
		}
	}
}

// AskOrder carries an order from the admin's computer to the validator phone.
func (s *Service) AskOrder(by Caller, in OrderIn) (Validation, error) {
	if !orderChallenge.MatchString(in.Challenge) || !orderVerb.MatchString(in.Verb) ||
		len(in.Facts) > 4000 || !strings.HasPrefix(in.Facts, "{") || !json.Valid([]byte(in.Facts)) {
		return Validation{}, Invalid("invalid order")
	}
	t, err := s.terminal(by.Term)
	if err != nil {
		return Validation{}, ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepOrders()
	if len(s.orders) >= maxOrders {
		return Validation{}, Invalid("too many orders waiting")
	}
	o := &pendingOrder{Validation: Validation{Request: randomID(), Kind: "order", Origin: t.Name,
		Expires: s.now().Add(adminRequestTTL).Unix(), Challenge: in.Challenge, Verb: in.Verb, Facts: in.Facts},
		terminal: t.ID}
	s.orders[o.Request] = o
	return o.Validation, nil
}

// SignOrder is the validator phone's Face ID signature on an order, checked
// here only to keep garbage out. Never from outside the house.
func (s *Service) SignOrder(id, kid string, sig []byte, out bool) error {
	if out {
		return ErrDenied
	}
	k, err := s.keyRecord(kid)
	if err != nil || k.status != "active" || !s.validatorPhone(k) {
		return ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepOrders()
	o, ok := s.orders[id]
	if !ok || o.sig != nil || !k.pub.Verify([]byte(o.Challenge+o.Verb+o.Facts), sig) {
		return ErrDenied
	}
	o.kid, o.sig = kid, sig
	s.store.log("order.sign", o.Verb+" by "+kid)
	return nil
}

// OrderSignature gives the computer that asked the phone's signature, once:
// nil while it waits.
func (s *Service) OrderSignature(id string, by Caller) (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepOrders()
	o, ok := s.orders[id]
	if !ok || o.terminal != by.Term {
		return nil, ErrNotFound
	}
	if o.sig == nil {
		return map[string]any{}, nil
	}
	delete(s.orders, id)
	return map[string]any{"kid": o.kid, "sig": o.sig}, nil
}

// SetValidator makes a phone a validator of the admin's requests, signed by
// a validator already (the YubiKey): its bio key then opens admin sessions.
// Removing it needs the admin session only.
func (s *Service) SetValidator(id string, on bool, p *Proof) error {
	if on {
		if p == nil {
			return ErrDenied
		}
		if _, err := s.prove(*p, "validator", domainValidator, id); err != nil {
			return err
		}
		var bio int
		s.store.db.QueryRow(`SELECT count(*) FROM keys WHERE terminal = ? AND role = 'bio'`, id).Scan(&bio)
		if bio == 0 {
			return Invalid("this phone has no biometric key")
		}
	}
	res, err := s.store.db.Exec(`UPDATE terminals SET validator = ? WHERE id = ? AND type = 'phone' AND status = 'active'`, on, id)
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	s.store.log("terminal.validator", fmt.Sprintf("%s %t", id, on))
	if on {
		t, _ := s.terminal(id)
		s.notify("Nouveau téléphone validateur : " + t.Name)
	}
	return nil
}

// --- Blocking a terminal (§2.10) ---

// BlockTerminal is done by the admin, or by a person of level ≤ 1 from
// another terminal. Only the admin unblocks.
func (s *Service) BlockTerminal(id string, by Caller) error {
	if by.Profile != auth.ProfileAdmin && (by.Profile != auth.ProfilePerson || *by.Lvl > 1 || by.Term == id) {
		return ErrDenied
	}
	res, err := s.store.db.Exec(`UPDATE terminals SET status = 'blocked' WHERE id = ? AND status = 'active'`, id)
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	s.store.db.Exec(`DELETE FROM sessions WHERE terminal = ?`, id)
	s.revoke("term:" + id)
	s.bumpConfig()
	s.store.log("terminal.block", id+" by "+by.Sub)
	s.notify("Terminal bloqué : " + id)
	return nil
}

func (s *Service) UnblockTerminal(id string) error {
	res, err := s.store.db.Exec(`UPDATE terminals SET status = 'active' WHERE id = ? AND status = 'blocked'`, id)
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	s.bumpConfig()
	s.store.log("terminal.unblock", id)
	return nil
}
