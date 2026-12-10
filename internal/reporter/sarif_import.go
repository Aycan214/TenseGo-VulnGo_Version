package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Errtu0/vulngo/internal/scanner"
)

// ImportSARIF reads SARIF 2.1.0 files from other tools (CodeQL, Semgrep,
// SonarQube, ...) and turns their results into findings of the "import"
// check, so they share the report, the readiness score and the gate.
func ImportSARIF(paths []string) ([]scanner.Finding, []scanner.Rule, []string, error) {
	var findings []scanner.Finding
	var rules []scanner.Rule
	var tools []string
	seenRule := map[string]bool{}
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("--import-sarif: %w", err)
		}
		var doc sarifDoc
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Runs) == 0 {
			return nil, nil, nil, fmt.Errorf("--import-sarif: %s is not a SARIF file", p)
		}
		for _, run := range doc.Runs {
			tool := run.Tool.Driver.Name
			if tool == "" {
				tool = "tool"
			}
			if strings.EqualFold(tool, "vulngo") {
				continue // our own report
			}
			tools = appendUnique(tools, tool)
			slug := slugify(tool)
			defs := map[string]sarifRuleDef{}
			for _, d := range run.Tool.Driver.Rules {
				defs[d.ID] = d
			}
			for _, res := range run.Results {
				def := defs[res.RuleID]
				id := "import." + slug + "." + slugify(res.RuleID)
				rule := scanner.Rule{
					ID: id, Title: firstNonEmpty(def.ShortDescription.Text, def.Name, res.RuleID),
					Severity:    sarifSeverity(def, res),
					Description: firstNonEmpty(def.FullDescription.Text, res.Message.Text, def.ShortDescription.Text),
					Remediation: firstNonEmpty(def.Help.Text, "See "+tool+"'s documentation for "+res.RuleID+"."),
					CWE:         sarifCWE(def),
					Category:    scanner.CategoryCode,
				}
				if def.HelpURI != "" {
					rule.References = []string{def.HelpURI}
				}
				if !seenRule[id] {
					seenRule[id] = true
					rules = append(rules, rule)
				}
				uri, line := "", 0
				if len(res.Locations) > 0 {
					loc := res.Locations[0].PhysicalLocation
					uri = strings.TrimPrefix(loc.ArtifactLocation.URI, "file://")
					line = loc.Region.StartLine
				}
				if uri == "" {
					uri = "."
				}
				f := scanner.NewCodeFinding(rule, uri, line, tool+": "+res.Message.Text, tool+"|"+res.RuleID+"|"+res.Message.Text)
				f.Check, f.Category = "import", scanner.CategoryCode
				findings = append(findings, f)
			}
		}
	}
	return findings, rules, tools, nil
}

type sarifRuleDef struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	HelpURI          string `json:"helpUri"`
	ShortDescription struct {
		Text string `json:"text"`
	} `json:"shortDescription"`
	FullDescription struct {
		Text string `json:"text"`
	} `json:"fullDescription"`
	Help struct {
		Text string `json:"text"`
	} `json:"help"`
	DefaultConfiguration struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Properties map[string]any `json:"properties"`
}

type importedResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message struct {
		Text string `json:"text"`
	} `json:"message"`
	Locations []struct {
		PhysicalLocation struct {
			ArtifactLocation struct {
				URI string `json:"uri"`
			} `json:"artifactLocation"`
			Region struct {
				StartLine int `json:"startLine"`
			} `json:"region"`
		} `json:"physicalLocation"`
	} `json:"locations"`
}

type sarifDoc struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Name  string         `json:"name"`
				Rules []sarifRuleDef `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []importedResult `json:"results"`
	} `json:"runs"`
}

// sarifSeverity uses the security-severity score when the tool gives one
// (GitHub's convention), else the SARIF level.
func sarifSeverity(def sarifRuleDef, res importedResult) scanner.Severity {
	if v, ok := def.Properties["security-severity"]; ok {
		if score, err := strconv.ParseFloat(fmt.Sprint(v), 64); err == nil {
			switch {
			case score >= 9:
				return scanner.SeverityCritical
			case score >= 7:
				return scanner.SeverityHigh
			case score >= 4:
				return scanner.SeverityMedium
			case score > 0:
				return scanner.SeverityLow
			}
		}
	}
	level := res.Level
	if level == "" {
		level = def.DefaultConfiguration.Level
	}
	switch level {
	case "error":
		return scanner.SeverityHigh
	case "warning", "":
		return scanner.SeverityMedium
	case "note":
		return scanner.SeverityLow
	}
	return scanner.SeverityInfo
}

var cweTag = regexp.MustCompile(`(?i)cwe[-/](\d+)`)

func sarifCWE(def sarifRuleDef) string {
	if tags, ok := def.Properties["tags"].([]any); ok {
		for _, t := range tags {
			if m := cweTag.FindStringSubmatch(fmt.Sprint(t)); m != nil {
				return "CWE-" + strings.TrimLeft(m[1], "0")
			}
		}
	}
	return ""
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	s = strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" {
		return "rule"
	}
	return s
}

func firstNonEmpty(list ...string) string {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func appendUnique(list []string, s string) []string {
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}
