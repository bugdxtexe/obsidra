// Command sqlitestress exercises modernc SQLite WAL + FTS5 trigram under concurrent
// writers/readers, mirroring the traffic index's write shape, to reproduce the SIGBUS.
package main

import (
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// validateDBPath refuses any -db path outside the temp directories unless
// force is set (IN-26): this tool deletes the file at -db before opening it,
// so pointing it at a real database path is data loss by typo.
func validateDBPath(path string, force bool) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("empty -db path")
	}
	if force {
		return nil
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return fmt.Errorf("refusing non-/tmp db path %q (use a path under /tmp or pass -force)", path)
	}
	for _, dir := range []string{"/tmp", os.TempDir()} {
		base := filepath.Clean(dir)
		if clean == base || strings.HasPrefix(clean, base+string(filepath.Separator)) {
			return nil
		}
	}
	return fmt.Errorf("refusing non-/tmp db path %q (use a path under /tmp or pass -force)", path)
}

func main() {
	path := flag.String("db", "/tmp/sqlitestress.sqlite", "database path")
	dur := flag.Duration("duration", 5*time.Minute, "run duration")
	writers := flag.Int("writers", 4, "concurrent writers")
	readers := flag.Int("readers", 2, "concurrent readers")
	force := flag.Bool("force", false, "allow a -db path outside /tmp (the file is DELETED first)")
	flag.Parse()
	if err := validateDBPath(*path, *force); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	_ = os.Remove(*path)
	dsn := "file:" + *path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		panic(err)
	}
	db.SetMaxOpenConns(*writers + *readers + 4)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS ex(id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, body BLOB)`); err != nil {
		panic(err)
	}
	ftsErr := func() error {
		_, err := db.Exec(`CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(content, tokenize='trigram')`)
		return err
	}()
	if ftsErr != nil {
		fmt.Println("fts unavailable:", ftsErr)
	}
	fmt.Printf("db=%s writers=%d readers=%d duration=%s fts=%v\n", *path, *writers, *readers, *dur, ftsErr == nil)
	deadline := time.Now().Add(*dur)
	var wg sync.WaitGroup
	var ops, bytes int64
	for w := 0; w < *writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(w) + time.Now().UnixNano()))
			words := []string{"alpha", "beta", "gamma", "delta", "token", "invoice", "profile", "mfa", "session", "search"}
			for time.Now().Before(deadline) {
				n := 2048 + r.Intn(6144)
				body := make([]byte, n)
				r.Read(body)
				var sb strings.Builder
				for i := 0; i < 40; i++ {
					sb.WriteString(words[r.Intn(len(words))])
					sb.WriteByte(' ')
				}
				tx, err := db.Begin()
				if err != nil {
					fmt.Println("begin:", err)
					continue
				}
				if _, err := tx.Exec(`INSERT INTO ex(host,body) VALUES(?,?)`, fmt.Sprintf("h%d", w), body); err != nil {
					fmt.Println("insert:", err)
				}
				if ftsErr == nil {
					if _, err := tx.Exec(`INSERT INTO fts(content) VALUES(?)`, sb.String()); err != nil {
						fmt.Println("fts insert:", err)
					}
				}
				if err := tx.Commit(); err != nil {
					fmt.Println("commit:", err)
				}
				atomic.AddInt64(&ops, 1)
				atomic.AddInt64(&bytes, int64(n))
			}
		}(w)
	}
	for r := 0; r < *readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				var n int
				_ = db.QueryRow(`SELECT count(*) FROM ex WHERE id > (SELECT max(id)-200 FROM ex)`).Scan(&n)
				if ftsErr == nil {
					_ = db.QueryRow(`SELECT count(*) FROM fts WHERE fts MATCH 'invoice OR token'`).Scan(&n)
				}
				_, _ = db.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
				atomic.AddInt64(&ops, 1)
			}
		}()
	}
	wg.Wait()
	_ = db.Close()
	fmt.Printf("done ops=%d bytes=%d\n", ops, bytes)
}
