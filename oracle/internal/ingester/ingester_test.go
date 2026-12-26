package ingester

import (
	"encoding/xml"
	"testing"
)

func TestNormaliseNameAndTokenOrderInvariance(t *testing.T) {
	// Diacritics & punctuation stripped, tokens sorted
	if got := NormaliseName("José-María  Müller"); got != "JOSE MARIA MULLER" {
		t.Fatalf("unexpected normalised name: %q", got)
	}

	// OFAC (Last First) vs EU/UN (First Last) must hash identically
	hOFAC := ComputeCanonicalHash("Doe John", "P123456")
	hEU := ComputeCanonicalHash("John Doe", "p123456")
	if hOFAC != hEU {
		t.Fatalf("cross-list hash mismatch: %s vs %s", hOFAC, hEU)
	}
}

func TestOFACAKAExpansionAndDeduplication(t *testing.T) {
	xmlData := `<sdnList>
		<sdnEntry>
			<uid>100</uid>
			<lastName>Doe</lastName>
			<firstName>John</firstName>
			<idList><id><idType>Passport</idType><idNumber>AB123</idNumber></id></idList>
			<akaList>
				<aka><category>strong</category><lastName>Al-Fulan</lastName><firstName>Yahya</firstName></aka>
				<aka><category>weak</category><lastName>Doe</lastName><firstName>John</firstName></aka>
			</akaList>
		</sdnEntry>
	</sdnList>`

	var list ofacSDNList
	if err := xml.Unmarshal([]byte(xmlData), &list); err != nil {
		t.Fatal(err)
	}
	entries := canonicaliseOFAC(list.SDNEntries[0])
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries before dedup, got %d", len(entries))
	}
	deduped := deduplicateEntries(entries)
	if len(deduped) != 2 {
		t.Fatalf("expected 2 entries after dedup, got %d", len(deduped))
	}
}

func TestEUAndUNParsing(t *testing.T) {
	euXML := `<export>
		<sanctionEntity euReferenceNumber="EU.1">
			<nameAlias wholeName="John Doe" strong="true"/>
			<nameAlias wholeName="Johnny Doe" strong="false"/>
			<identification identificationTypeCode="passport" number="AB123"/>
		</sanctionEntity>
	</export>`
	euEntries, err := parseEUXML([]byte(euXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(euEntries) != 2 {
		t.Fatalf("expected 2 EU entries, got %d", len(euEntries))
	}

	unXML := `<CONSOLIDATED_LIST>
		<INDIVIDUALS><INDIVIDUAL>
			<DATAID>UN.1</DATAID>
			<FIRST_NAME>John</FIRST_NAME>
			<SECOND_NAME>Doe</SECOND_NAME>
			<INDIVIDUAL_DOCUMENT><TYPE_OF_DOCUMENT>Passport</TYPE_OF_DOCUMENT><NUMBER>AB123</NUMBER></INDIVIDUAL_DOCUMENT>
		</INDIVIDUAL></INDIVIDUALS>
	</CONSOLIDATED_LIST>`
	unEntries, err := parseUNXML([]byte(unXML))
	if err != nil {
		t.Fatal(err)
	}
	if len(unEntries) != 1 || unEntries[0].CanonicalHash != euEntries[0].CanonicalHash {
		t.Fatalf("expected UN entry hash to match EU primary entry")
	}
}
