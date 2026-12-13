package main

// F-014 T-31 (F-014-AC-51, AC-53; design §3.15; ADR-019): the offline
// documentation site.
//
//	releasegen docs -out DIR [-src docs] [-release VERSION]
//	    builds DIR (which must not exist) from the Markdown in -src with
//	    internal/docsite and checks it: every link and anchor resolves,
//	    every page has the accessible template, nothing is loaded from
//	    another host. It prints the number of pages. The air-gap package
//	    (releasegen package build) builds the same site into docs/.

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/rformer/fair-app/internal/docsite"
)

func docsCmd(args []string) error {
	fs := flag.NewFlagSet("docs", flag.ExitOnError)
	src := fs.String("src", "docs", "the documentation directory")
	out := fs.String("out", "", "the site directory (must not exist)")
	release := fs.String("release", "dev", "the release the site documents")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("docs: -out is required")
	}
	site, err := docsite.Build(docsite.Options{Src: *src, Out: *out, Release: *release})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "docs %s: %d pages, %d files in %s\n", *release, len(site.Pages), len(site.Files), *out)
	return nil
}
