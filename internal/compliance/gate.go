package compliance

// F-014 T-29 (F-014-AC-43, AC-44; design §3.13): the release gate over the
// statements. A release publishes a component definition only from
// statements that are signed off (status approved) and pass Check, and
// only when every approved feature with implemented tasks has statements.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// StatementsDir is the statements' directory, relative to the repository.
const StatementsDir = "compliance/statements"

// Approved is a statements file's signed-off status.
const Approved = "approved"

// LoadDir reads every F-*.yaml in dir (sorted by name), each checked by
// Check against the repository at root and named after its feature. With
// release set it refuses any file that is not signed off (AC-44): a
// release never publishes a draft statement.
func LoadDir(dir, root string, release bool) ([]*Statements, error) {
	files, err := filepath.Glob(filepath.Join(dir, "F-*.yaml"))
	if err != nil {
		return nil, err
	}
	slices.Sort(files)
	var all []*Statements
	var errs []error
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the repository's statements
		if err != nil {
			return nil, err
		}
		s, err := Load(b)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
			continue
		}
		if want := strings.TrimSuffix(filepath.Base(f), ".yaml"); s.Feature != want {
			errs = append(errs, fmt.Errorf("%s: the file states feature %q", f, s.Feature))
		}
		if err := Check(s, root); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f, err))
		}
		if release && s.Status != Approved {
			errs = append(errs, fmt.Errorf("%s: status %q: a release publishes only signed-off statements (status approved)", f, s.Status))
		}
		all = append(all, s)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("compliance: no statements in %s", dir)
	}
	return all, nil
}

// Feature is a feature spec as the gate sees it.
type Feature struct {
	ID          string // F-001
	Dir         string // specs/features/<dir>
	Status      string // the requirements' status: Approved, In Progress, ...
	Approved    bool   // Approved or later (Approved, In Progress, Done)
	Implemented int    // tasks marked Done in tasks.md
}

var (
	statusRE   = regexp.MustCompile(`(?m)^Status:\s*\**([A-Za-z][A-Za-z ]*?)\**\s*(?:\(|\||$)`)
	taskRowRE  = regexp.MustCompile(`^\|\s*T-[0-9]+[a-z]?\s*\|`)
	featureDir = regexp.MustCompile(`^(F-[0-9]{3})-`)
)

// approvedStatuses are the requirements statuses at or past approval
// (specs/00-workflow.md: Draft, In Review, Approved, In Progress, Done,
// Superseded).
var approvedStatuses = map[string]bool{"Approved": true, "In Progress": true, "Done": true}

// Features reads every feature under root's specs/features: its
// requirements' status line and the number of its tasks marked Done (a
// task row of tasks.md whose last cell, the status, begins with "Done").
func Features(root string) ([]Feature, error) {
	dirs, err := filepath.Glob(filepath.Join(root, "specs", "features", "F-*"))
	if err != nil {
		return nil, err
	}
	slices.Sort(dirs)
	var out []Feature
	for _, d := range dirs {
		m := featureDir.FindStringSubmatch(filepath.Base(d))
		if m == nil {
			continue
		}
		req, err := os.ReadFile(filepath.Join(d, "requirements.md")) // #nosec G304 -- the repository's specs
		if err != nil {
			return nil, err
		}
		f := Feature{ID: m[1], Dir: filepath.Base(d)}
		if s := statusRE.FindSubmatch(req); s != nil {
			f.Status = strings.TrimSpace(string(s[1]))
		}
		f.Approved = approvedStatuses[f.Status]
		tasks, err := os.ReadFile(filepath.Join(d, "tasks.md")) // #nosec G304 -- the repository's specs
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		f.Implemented = doneTasks(tasks)
		out = append(out, f)
	}
	return out, nil
}

// doneTasks counts the task rows whose status cell begins with "Done".
func doneTasks(md []byte) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(md))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !taskRowRE.MatchString(line) {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if strings.HasPrefix(strings.TrimSpace(cells[len(cells)-1]), "Done") {
			n++
		}
	}
	return n
}

// MissingStatements lists the features under root that a release must
// have statements for and does not (AC-44, design §3.13): approved (or
// later) with at least one implemented task, and no
// compliance/statements/<feature>.yaml.
func MissingStatements(root string) ([]string, error) {
	fs, err := Features(root)
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, f := range fs {
		if !f.Approved || f.Implemented == 0 {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(StatementsDir), f.ID+".yaml")); errors.Is(err, os.ErrNotExist) {
			missing = append(missing, f.ID)
		} else if err != nil {
			return nil, err
		}
	}
	return missing, nil
}
