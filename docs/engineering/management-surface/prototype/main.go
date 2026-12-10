package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

var defaultProducts = []Product{
	{Component: "proxy", ModuleDir: ".", MainPkg: "github.com/KidCarmi/Culvert"},
	{Component: "maint", ModuleDir: "cmd/culvert-maint", MainPkg: "culvert-maint"},
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: proto discover|check ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "discover":
		fs := flag.NewFlagSet("discover", flag.ExitOnError)
		repo := fs.String("repo", ".", "repo root")
		_ = fs.Parse(os.Args[2:])
		decls, issues, err := discover(*repo, defaultProducts)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("id\tkind\tcomponent\tkey\tdynamic\tpos\tdetail")
		for _, d := range decls {
			fmt.Printf("%s\t%s\t%s\t%s\t%v\t%s\t%s\n", d.ID(), d.Kind, d.Component, d.Key, d.Dynamic, d.Pos, d.Detail)
		}
		for _, i := range issues {
			fmt.Fprintln(os.Stderr, "ISSUE", i)
		}
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "unknown", strings.Join(os.Args[1:], " "))
		os.Exit(2)
	}
}
