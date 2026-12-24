package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/kingtechies/linearjeph-sdk/go/prophecy"
)

const oracleUsage = "usage: prophecy oracle tools [--json]\n       prophecy oracle <tool> [--input file.json|-] [--save] [--json]"

func oracle(args []string, in io.Reader, out, errw io.Writer) int {
	var tool, input string
	var asJSON, save bool
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--json":
			asJSON = true
		case a == "--save":
			save = true
		case a == "--input" && i+1 < len(args):
			i++
			input = args[i]
		case tool == "" && !strings.HasPrefix(a, "-"):
			tool = a
		default:
			fmt.Fprintln(errw, oracleUsage)
			return 2
		}
	}
	if tool == "" {
		fmt.Fprintln(errw, oracleUsage)
		return 2
	}
	var body map[string]any
	if input != "" && tool != "tools" {
		var raw []byte
		var err error
		if input == "-" {
			raw, err = io.ReadAll(in)
		} else {
			raw, err = os.ReadFile(input)
		}
		if err != nil {
			fmt.Fprintln(errw, "read failed:", err)
			return 1
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if dec.Decode(&body) != nil || body == nil || dec.Decode(new(any)) != io.EOF {
			fmt.Fprintln(errw, "input is not a JSON object")
			return 1
		}
	}
	c, err := client()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer c.Close(0)
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if tool == "tools" {
		cat, err := c.OracleTools(context.Background())
		if err != nil {
			fmt.Fprintln(errw, "oracle failed:", err)
			return 1
		}
		if asJSON {
			enc.Encode(cat)
			return 0
		}
		for _, t := range cat.Tools {
			fmt.Fprintf(out, "%-24s %-10s %s\n", t.Key, t.Basis, t.Title)
		}
		return 0
	}
	res, err := c.Oracle(context.Background(), tool, body, prophecy.OracleOptions{Save: save})
	if err != nil {
		fmt.Fprintln(errw, "oracle failed:", err)
		return 1
	}
	p := res.Plain
	if asJSON || p == nil {
		enc.Encode(res.Raw)
		return 0
	}
	fmt.Fprintf(out, "%s\n\nWhat this is: %s\nWhat it means: %s\nWhat to do next: %s\nHow far to rely on it: %s\n", res.Title, p.What, p.Means, p.Next, p.Trust)
	if len(p.Words) > 0 {
		fmt.Fprintln(out, "\nWords used:")
		for _, w := range p.Words {
			fmt.Fprintf(out, "  %s: %s\n", w.Term, w.Meaning)
		}
	}
	return 0
}
