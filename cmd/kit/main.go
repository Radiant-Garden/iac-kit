// kit checks the files of an infrastructure repository (catalog.yml,
// dns/records.yml, secrets/register.yml), derives the model from them and
// answers questions about them. OpenTofu starts it through the kit's modules.
//
//	kit catalog [-f catalog.yml] [--json] <command> [argument]
//	kit dns     [-c catalog.yml] [-f dns/records.yml] [--json] <command> [argument]
//	kit secrets [-f secrets/register.yml] [--json] <command> [argument]
//	kit tofu catalog | dns     (the protocol of OpenTofu's external data source)
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/cli/catalogcmd"
	"github.com/Radiant-Garden/iac-kit/internal/cli/dnscmd"
	"github.com/Radiant-Garden/iac-kit/internal/cli/secretscmd"
)

const usage = `kit – check the files of an infrastructure repository and look things up in them.

  kit catalog [-f catalog.yml] [--json] <command> [argument]
  kit dns     [-c catalog.yml] [-f dns/records.yml] [--json] <command> [argument]
  kit secrets [-f secrets/register.yml] [--json] <command> [argument]

  kit <catalog|dns|secrets> --help   lists the commands.
`

func main() {
	err := run(os.Args[1:])
	if err == nil {
		return
	}
	code := 1
	if e, ok := err.(*cli.ExitError); ok {
		code = e.Code
		if e.Msg != "" {
			fmt.Fprintln(os.Stderr, e.Msg)
		}
	} else {
		fmt.Fprintln(os.Stderr, "kit:", err)
	}
	os.Exit(code)
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return &cli.ExitError{Code: 2}
	}
	switch args[0] {
	case "catalog":
		return catalogcmd.Main(args[1:])
	case "dns":
		return dnscmd.Main(args[1:])
	case "secrets":
		return secretscmd.Main(args[1:])
	case "tofu":
		return tofu(args[1:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return nil
	}
	fmt.Fprint(os.Stderr, usage)
	return cli.Fail(2, "kit: unknown command %s", args[0])
}

// tofu speaks the protocol of OpenTofu's external data source: a JSON object
// of strings on stdin, a JSON object of strings on stdout, and on failure a
// message on stderr and a non-zero exit. This path reads files only: no
// network, no environment.
func tofu(args []string) error {
	if len(args) != 1 {
		return cli.Fail(2, "kit tofu: needs catalog or dns")
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var query map[string]string
	if err := json.Unmarshal(data, &query); err != nil {
		return cli.Fail(2, "kit tofu: the query is no JSON object of strings: %v", err)
	}
	var result map[string]string
	switch args[0] {
	case "catalog":
		result, err = catalogcmd.Tofu(query)
	case "dns":
		result, err = dnscmd.Tofu(query)
	default:
		return cli.Fail(2, "kit tofu: unknown %s", args[0])
	}
	if err != nil {
		return err
	}
	out, err := cli.Marshal(result)
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}
