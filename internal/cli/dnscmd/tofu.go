package dnscmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Radiant-Garden/iac-kit/internal/catalog"
	"github.com/Radiant-Garden/iac-kit/internal/cli"
	"github.com/Radiant-Garden/iac-kit/internal/records"
)

// Tofu answers the external data source of the dns module. The query names
// the records file and hands on the catalog's model (`catalog`, with its
// `form`), so the catalog is evaluated once. The result is the list as JSON,
// before the root's addresses are bound: the module binds them, since they
// can be unknown until apply. A file that breaks rules is a verdict (ok,
// errors), not a failure. It reads the one file and nothing else.
func Tofu(query map[string]string) (map[string]string, error) {
	file := query["file"]
	if file == "" || query["catalog"] == "" {
		return nil, cli.Fail(2, "kit tofu dns: the query needs file and catalog")
	}
	if form := query["form"]; form != strconv.Itoa(catalog.Form) {
		return nil, cli.Fail(2, "kit tofu dns: the catalog's model has form %q; this kit reads form %d (the catalog and dns modules come from different versions of the kit)", form, catalog.Form)
	}
	var cat catalog.Model
	if err := json.Unmarshal([]byte(query["catalog"]), &cat); err != nil {
		return nil, cli.Fail(2, "kit tofu dns: the catalog's model is not JSON: %v", err)
	}
	// Messages name the file as the root wrote it (shown).
	shown := filepath.Clean(query["shown"])
	if query["shown"] == "" {
		shown = file
	}
	st, err := os.Stat(file)
	if err != nil || st.IsDir() {
		return cli.Verdict(fmt.Sprintf("DNS: %s not found.", shown), nil), nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return cli.Verdict(fmt.Sprintf("DNS: %s can't be read: %v", shown, err), nil), nil
	}
	res := records.Parse(shown, data, &cat, nil)
	if !res.OK() {
		return cli.Verdict(cli.FindingLines(res.Findings.Findings), nil), nil
	}
	model, err := cli.Marshal(cli.Plain(res.Model))
	if err != nil {
		return nil, err
	}
	return cli.Verdict("", map[string]string{"model": string(model)}), nil
}
