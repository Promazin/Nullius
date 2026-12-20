package ingester

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ── EU Consolidated XML schema ────────────────────────────────────────────────

type euExport struct {
	XMLName  xml.Name   `xml:"export"`
	Entities []euEntity `xml:"sanctionEntity"`
}

type euEntity struct {
	LogicalID string       `xml:"euReferenceNumber,attr"`
	Names     []euName     `xml:"nameAlias"`
	IDs       []euDocument `xml:"identification"`
}

type euName struct {
	WholeName string `xml:"wholeName,attr"`
	Strong    string `xml:"strong,attr"`
}

type euDocument struct {
	Type   string `xml:"identificationTypeCode,attr"`
	Number string `xml:"number,attr"`
}

func (ing *Ingester) fetchEU(ctx context.Context) ([]CanonicalEntry, error) {
	body, err := ing.getXML(ctx, euListURL)
	if err != nil {
		return nil, err
	}
	return parseEUXML(body)
}

func parseEUXML(body []byte) ([]CanonicalEntry, error) {
	var list euExport
	if err := xml.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("parsing EU XML: %w", err)
	}

	entries := make([]CanonicalEntry, 0, len(list.Entities))
	for _, e := range list.Entities {
		if len(e.Names) == 0 {
			continue
		}
		rawName := e.Names[0].WholeName
		for _, n := range e.Names {
			if n.Strong == "true" && n.WholeName != "" {
				rawName = n.WholeName
				break
			}
		}
		normName := normaliseName(rawName)
		if normName == "" {
			continue
		}

		primaryID := selectEUID(e.IDs)
		entries = append(entries, CanonicalEntry{
			ListSource:        "EU_CONSOLIDATED",
			SourceID:          e.LogicalID,
			NormalisedName:    normName,
			PrimaryIdentifier: primaryID,
			CanonicalHash:     computeCanonicalHash(normName, primaryID),
		})
	}
	return entries, nil
}

func selectEUID(ids []euDocument) string {
	priority := map[string]int{
		"passport":   1,
		"id":         2,
		"tax":        3,
		"commercial": 4,
	}
	best := ""
	bestP := 999
	for _, id := range ids {
		p, ok := priority[strings.ToLower(id.Type)]
		if !ok {
			p = 100
		}
		if id.Number != "" && p < bestP {
			best = id.Number
			bestP = p
		}
	}
	return best
}

// ── UN Consolidated XML schema ────────────────────────────────────────────────

type unConsolidatedList struct {
	XMLName     xml.Name       `xml:"CONSOLIDATED_LIST"`
	Individuals []unIndividual `xml:"INDIVIDUALS>INDIVIDUAL"`
	Entities    []unEntity     `xml:"ENTITIES>ENTITY"`
}

type unIndividual struct {
	DataID     string       `xml:"DATAID"`
	FirstName  string       `xml:"FIRST_NAME"`
	SecondName string       `xml:"SECOND_NAME"`
	ThirdName  string       `xml:"THIRD_NAME"`
	Documents  []unDocument `xml:"INDIVIDUAL_DOCUMENT"`
}

type unEntity struct {
	DataID    string `xml:"DATAID"`
	FirstName string `xml:"FIRST_NAME"`
}

type unDocument struct {
	Type   string `xml:"TYPE_OF_DOCUMENT"`
	Number string `xml:"NUMBER"`
}

func (ing *Ingester) fetchUN(ctx context.Context) ([]CanonicalEntry, error) {
	body, err := ing.getXML(ctx, unListURL)
	if err != nil {
		return nil, err
	}
	return parseUNXML(body)
}

func parseUNXML(body []byte) ([]CanonicalEntry, error) {
	var list unConsolidatedList
	if err := xml.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("parsing UN XML: %w", err)
	}

	entries := make([]CanonicalEntry, 0, len(list.Individuals)+len(list.Entities))
	for _, ind := range list.Individuals {
		full := strings.TrimSpace(strings.Join([]string{ind.FirstName, ind.SecondName, ind.ThirdName}, " "))
		normName := normaliseName(full)
		if normName == "" {
			continue
		}
		primaryID := selectUNID(ind.Documents)
		entries = append(entries, CanonicalEntry{
			ListSource:        "UN_CONSOLIDATED",
			SourceID:          ind.DataID,
			NormalisedName:    normName,
			PrimaryIdentifier: primaryID,
			CanonicalHash:     computeCanonicalHash(normName, primaryID),
		})
	}
	for _, ent := range list.Entities {
		normName := normaliseName(ent.FirstName)
		if normName == "" {
			continue
		}
		entries = append(entries, CanonicalEntry{
			ListSource:        "UN_CONSOLIDATED",
			SourceID:          ent.DataID,
			NormalisedName:    normName,
			PrimaryIdentifier: "",
			CanonicalHash:     computeCanonicalHash(normName, ""),
		})
	}
	return entries, nil
}

func selectUNID(docs []unDocument) string {
	for _, d := range docs {
		if strings.EqualFold(d.Type, "Passport") && d.Number != "" {
			return d.Number
		}
	}
	for _, d := range docs {
		if d.Number != "" {
			return d.Number
		}
	}
	return ""
}

// ── Shared helpers ────────────────────────────────────────────────────────────

func (ing *Ingester) getXML(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Accept", "application/xml")

	resp, err := ing.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HTTP get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading body: %w", err)
	}
	return body, nil
}

func deduplicateEntries(entries []CanonicalEntry) []CanonicalEntry {
	seen := make(map[string]struct{}, len(entries))
	out := make([]CanonicalEntry, 0, len(entries))
	for _, e := range entries {
		if _, ok := seen[e.CanonicalHash]; ok {
			continue
		}
		seen[e.CanonicalHash] = struct{}{}
		out = append(out, e)
	}
	return out
}
