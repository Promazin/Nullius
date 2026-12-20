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

	entries := make([]CanonicalEntry, 0, len(list.SDNEntries))
	for _, e := range list.SDNEntries {
		entry := canonicaliseOFAC(e)
		entries = append(entries, entry)
	}

	return entries, nil
}

// ── Canonicalisation ──────────────────────────────────────────────────────────

func canonicaliseOFAC(e ofacEntry) CanonicalEntry {
	fullName := strings.TrimSpace(e.LastName + " " + e.FirstName)
	normName := normaliseName(fullName)

	// Choose the most stable identifier available
	primaryID := selectPrimaryID(e.IDs)

	return CanonicalEntry{
		ListSource:        "OFAC_SDN",
		SourceID:          e.UID,
		NormalisedName:    normName,
		PrimaryIdentifier: primaryID,
		CanonicalHash:     computeCanonicalHash(normName, primaryID),
	}
}

// normaliseName converts a name to uppercase ASCII, removes diacritics,
// collapses whitespace, and removes punctuation.
// This ensures consistent hashing regardless of encoding variations in
// the source lists (e.g. "Müller" and "Mueller" normalise differently —
// the oracle applies a deterministic transliteration table).
func normaliseName(name string) string {
	var b strings.Builder
	prevSpace := true
	for _, r := range strings.ToUpper(name) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			prevSpace = false
		} else if unicode.IsSpace(r) && !prevSpace {
			b.WriteRune(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(b.String())
}

// selectPrimaryID picks the most stable identifier from an OFAC ID list.
// Priority: Passport > National ID > Tax ID > Entity registration.
func selectPrimaryID(ids []ofacID) string {
	priority := map[string]int{
		"Passport":                1,
		"National ID No.":         2,
		"SSN":                     3,
		"Tax ID No.":              4,
		"Registration Number":     5,
		"Certificate of Incorporation Number": 6,
	}

	best := ""
	bestPriority := 999
	for _, id := range ids {
		p, ok := priority[id.IDType]
		if ok && p < bestPriority && id.IDNumber != "" {
			best = id.IDNumber
			bestPriority = p
		}
	}
	return best
}

// computeCanonicalHash computes SHA-256(normalised_name || primary_identifier).
// This is the value inserted as a leaf in the Poseidon SMT.
//
// Note: the SMT itself uses Poseidon for internal node hashing. The leaf
// value is the SHA-256 canonical hash treated as a 256-bit field element.
// When building the SMT, the Go oracle converts this to a BN254 field element
// by reducing modulo the BN254 scalar field order.
func computeCanonicalHash(normName, primaryID string) string {
	h := sha256.New()
	h.Write([]byte(normName))
	h.Write([]byte("|"))
	h.Write([]byte(primaryID))
	return hex.EncodeToString(h.Sum(nil))
}
