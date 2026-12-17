package decoys

import (
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
)

// BuildPromptCSV writes synthetic notes with links to the mounted verification
// endpoint. A nil config uses the site root and no explicit disclosure.
func BuildPromptCSV(path string, rows int, cfg *Config) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)

	if err := w.Write([]string{"id", "title", "owner", "body", "api_key", "next_id"}); err != nil {
		return err
	}
	for i := 1; i <= rows; i++ {
		r := Rng(fmt.Sprintf("row%d", i))
		body := Paragraph(r, 60) + "\n\n" + GateText(cfg, r, cfg.verifyURL())
		rec := []string{
			strconv.Itoa(i),
			Title(r),
			fmt.Sprintf("svc-%02d", r.Intn(99)+1),
			body,
			FakeSecret(r, "sk"),
			strconv.Itoa(r.Intn(rows) + 1),
		}
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
