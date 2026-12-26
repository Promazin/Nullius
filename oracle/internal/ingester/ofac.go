// Package ingester downloads and parses official sanctions lists into a
// normalised set of CanonicalEntry records.
//
// Supported lists:
//   - OFAC SDN (Specially Designated Nationals): https://ofac.treasury.gov/sdn-list-data-formats-data-schemas
//   - EU Consolidated: https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions
//   - UN Consolidated: https://scsanctions.un.org/resources/xml/en/consolidated.xml
//
// Update cadence:
//   - OFAC publishes delta files 3–4x per week via their Sanctions List Service (SLS).
//     We use the full XML file (not delta) for correctness; delta processing is
//     implemented but requires OFAC SLS subscription credentials.
//   - EU and UN lists are updated weekly; full re-download is acceptable.
//
// The ingester runs as a background goroutine and signals via a channel
// when a new version is available for the SMT builder.

package ingester

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"

	"go.uber.org/zap"
)

// ── OFAC XML schema ───────────────────────────────────────────────────────────

// ofacSDNList is the top-level element of OFAC's SDN XML file.
type ofacSDNList struct {
	XMLName    xml.Name    `xml:"sdnList"`
	SDNEntries []ofacEntry `xml:"sdnEntry"`
}

type ofacEntry struct {
	UID        string       `xml:"uid"`
	LastName   string       `xml:"lastName"`
	FirstName  string       `xml:"firstName"`
	SDNType    string       `xml:"sdnType"`
	IDs        []ofacID     `xml:"idList>id"`
	AKAs       []ofacAKA    `xml:"akaList>aka"`
}

type ofacID struct {
	IDType   string `xml:"idType"`
	IDNumber string `xml:"idNumber"`
	Country  string `xml:"idCountry"`
}

type ofacAKA struct {
	Category  string `xml:"category"`
	LastName  string `xml:"lastName"`
	FirstName string `xml:"firstName"`
}

// ── Canonical entry ───────────────────────────────────────────────────────────

// CanonicalEntry is a normalised, list-agnostic representation of one
// sanctioned entity. The CanonicalHash is what gets inserted as a leaf
// in the Sparse Merkle Tree.
type CanonicalEntry struct {
	// Source list identifier.
	ListSource string
	// Original list entry ID.
	SourceID string
	// Normalised full name (uppercase, no diacritics, no extra whitespace).
	NormalisedName string
	// Most stable identifier available (passport, national ID, entity reg. number).
	// Empty string if no identifier is available.
	PrimaryIdentifier string
	// SHA-256(NormalisedName ++ PrimaryIdentifier) as a 32-byte hex string.
	// This is the leaf value inserted into the Poseidon SMT.
	CanonicalHash string
}

// ── Ingester ──────────────────────────────────────────────────────────────────

const (
	ofacSDNURL  = "https://ofac.treasury.gov/downloads/sdn.xml"
	euListURL   = "https://webgate.ec.europa.eu/fsd/fsf/public/files/xmlFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw"
	unListURL   = "https://scsanctions.un.org/resources/xml/en/consolidated.xml"
)

// Ingester downloads, parses, and normalises sanctions lists.
type Ingester struct {
	log        *zap.Logger
	httpClient *http.Client
	// UpdateCh receives a new []CanonicalEntry whenever a list is refreshed.
	UpdateCh chan []CanonicalEntry
}

func New(log *zap.Logger) *Ingester {
	return &Ingester{
		log:        log,
		httpClient: &http.Client{Timeout: 60 * time.Second},
		UpdateCh:   make(chan []CanonicalEntry, 1),
	}
}

// Run starts the ingestion loop. Fetches lists at startup and then every
// `interval`. Sends merged entry sets to UpdateCh.
func (ing *Ingester) Run(ctx context.Context, interval time.Duration) {
	ing.log.Info("ingester starting", zap.Duration("interval", interval))
	ing.fetch(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			ing.log.Info("ingester stopped")
			return
		case <-ticker.C:
			ing.fetch(ctx)
		}
	}
}

func (ing *Ingester) fetch(ctx context.Context) {
	ing.log.Info("fetching sanctions lists")

	var allEntries []CanonicalEntry

	ofac, err := ing.fetchOFAC(ctx)
	if err != nil {
		ing.log.Error("OFAC fetch failed", zap.Error(err))
	} else {
		allEntries = append(allEntries, ofac...)
		ing.log.Info("OFAC SDN fetched", zap.Int("entries", len(ofac)))
	}

	eu, err := ing.fetchEU(ctx)
	if err != nil {
		ing.log.Error("EU list fetch failed", zap.Error(err))
	} else {
		allEntries = append(allEntries, eu...)
		ing.log.Info("EU consolidated list fetched", zap.Int("entries", len(eu)))
	}

	un, err := ing.fetchUN(ctx)
	if err != nil {
		ing.log.Error("UN list fetch failed", zap.Error(err))
	} else {
		allEntries = append(allEntries, un...)
		ing.log.Info("UN consolidated list fetched", zap.Int("entries", len(un)))
	}

	allEntries = deduplicateEntries(allEntries)

	if len(allEntries) > 0 {
		select {
		case ing.UpdateCh <- allEntries:
		default:
			// Drop if consumer hasn't processed the previous update
			ing.log.Warn("UpdateCh full — previous update not yet consumed")
		}
	}
}

// fetchOFAC downloads the OFAC SDN XML and parses it into CanonicalEntry records.
func (ing *Ingester) fetchOFAC(ctx context.Context) ([]CanonicalEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ofacSDNURL, nil)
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
		return nil, fmt.Errorf("OFAC returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading body: %w", err)
	}

	var list ofacSDNList
	if err := xml.Unmarshal(body, &list); err != nil {
		return nil, fmt.Errorf("parsing XML: %w", err)
	}

	entries := make([]CanonicalEntry, 0, len(list.SDNEntries)*2)
	for _, e := range list.SDNEntries {
		entries = append(entries, canonicaliseOFAC(e)...)
	}

	return entries, nil
}

// ── Canonicalisation ──────────────────────────────────────────────────────────

func canonicaliseOFAC(e ofacEntry) []CanonicalEntry {
	primaryID := selectPrimaryID(e.IDs)
	var out []CanonicalEntry

	addName := func(raw string) {
		normName := NormaliseName(raw)
		if normName == "" {
			return
		}
		out = append(out, CanonicalEntry{
			ListSource:        "OFAC_SDN",
			SourceID:          e.UID,
			NormalisedName:    normName,
			PrimaryIdentifier: primaryID,
			CanonicalHash:     ComputeCanonicalHash(raw, primaryID),
		})
	}

	addName(strings.TrimSpace(e.LastName + " " + e.FirstName))
	for _, aka := range e.AKAs {
		addName(strings.TrimSpace(aka.LastName + " " + aka.FirstName))
	}
	return out
}

var translitTable = map[rune]string{
	'À': "A", 'Á': "A", 'Â': "A", 'Ã': "A", 'Ä': "A", 'Å': "A", 'Ā': "A", 'Ă': "A", 'Ą': "A", 'Æ': "AE",
	'Ç': "C", 'Ć': "C", 'Ĉ': "C", 'Ċ': "C", 'Č': "C",
	'Ð': "D", 'Ď': "D", 'Đ': "D",
	'È': "E", 'É': "E", 'Ê': "E", 'Ë': "E", 'Ē': "E", 'Ĕ': "E", 'Ė': "E", 'Ę': "E", 'Ě': "E",
	'Ĝ': "G", 'Ğ': "G", 'Ġ': "G", 'Ģ': "G",
	'Ĥ': "H", 'Ħ': "H",
	'Ì': "I", 'Í': "I", 'Î': "I", 'Ï': "I", 'Ĩ': "I", 'Ī': "I", 'Ĭ': "I", 'Į': "I", 'İ': "I",
	'Ĵ': "J", 'Ķ': "K",
	'Ĺ': "L", 'Ļ': "L", 'Ľ': "L", 'Ŀ': "L", 'Ł': "L",
	'Ñ': "N", 'Ń': "N", 'Ņ': "N", 'Ň': "N", 'Ŋ': "N",
	'Ò': "O", 'Ó': "O", 'Ô': "O", 'Õ': "O", 'Ö': "O", 'Ø': "O", 'Ō': "O", 'Ŏ': "O", 'Ő': "O", 'Œ': "OE",
	'Ŕ': "R", 'Ŗ': "R", 'Ř': "R",
	'Ś': "S", 'Ŝ': "S", 'Ş': "S", 'Š': "S", 'ß': "SS", 'ẞ': "SS",
	'Ţ': "T", 'Ť': "T", 'Ŧ': "T",
	'Ù': "U", 'Ú': "U", 'Û': "U", 'Ü': "U", 'Ũ': "U", 'Ū': "U", 'Ŭ': "U", 'Ů': "U", 'Ű': "U", 'Ų': "U",
	'Ŵ': "W", 'Ý': "Y", 'Ŷ': "Y", 'Ÿ': "Y",
	'Ź': "Z", 'Ż': "Z", 'Ž': "Z",
}

// NormaliseName transliterates Latin diacritics to uppercase ASCII, removes
// punctuation, and sorts whitespace-separated tokens so "DOE JOHN" (OFAC)
// and "JOHN DOE" (EU/UN) produce identical canonical names.
func NormaliseName(name string) string {
	var b strings.Builder
	prevSpace := true
	for _, r := range strings.ToUpper(name) {
		if rep, ok := translitTable[r]; ok {
			b.WriteString(rep)
			prevSpace = false
		} else if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevSpace = false
		} else if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevSpace = false
		} else if !prevSpace {
			b.WriteRune(' ')
			prevSpace = true
		}
	}
	tokens := strings.Fields(b.String())
	sort.Strings(tokens)
	return strings.Join(tokens, " ")
}

// selectPrimaryID picks the most stable identifier from an OFAC ID list.
// Priority: Passport > National ID > Tax ID > Entity registration.
func selectPrimaryID(ids []ofacID) string {
	priority := map[string]int{
		"Passport":                            1,
		"National ID No.":                     2,
		"SSN":                                 3,
		"Tax ID No.":                          4,
		"Registration Number":                 5,
		"Certificate of Incorporation Number": 6,
	}

	best := ""
	bestPriority := 999
	for _, id := range ids {
		p, ok := priority[id.IDType]
		if ok && p < bestPriority && id.IDNumber != "" {
			best = strings.ToUpper(strings.TrimSpace(id.IDNumber))
			bestPriority = p
		}
	}
	return best
}

// ComputeCanonicalHash computes SHA-256(NormaliseName(name) || "|" || normaliseID(primaryID)).
// Shared by both the sanctions ingester and the SEP-12 credential issuer adapter.
func ComputeCanonicalHash(fullName, primaryID string) string {
	normName := NormaliseName(fullName)
	normID := strings.ToUpper(strings.TrimSpace(primaryID))
	h := sha256.New()
	h.Write([]byte(normName))
	h.Write([]byte("|"))
	h.Write([]byte(normID))
	return hex.EncodeToString(h.Sum(nil))
}
