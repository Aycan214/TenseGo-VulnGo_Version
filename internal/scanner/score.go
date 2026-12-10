package scanner

import (
	"fmt"
	"math"
)

// Category groups checks for the launch readiness score.
type Category string

const (
	CategorySecurity      Category = "security"
	CategoryPerformance   Category = "performance"
	CategorySEO           Category = "seo"
	CategoryQuality       Category = "quality"
	CategoryDomain        Category = "domain"
	CategoryAccessibility Category = "accessibility"
	CategoryPrivacy       Category = "privacy"
	CategoryMobile        Category = "mobile"
	// CategoryCode holds repo-mode findings: the project's source code,
	// dependencies and build files.
	CategoryCode Category = "code"
)

// AllCategories lists categories in display order.
var AllCategories = []Category{CategorySecurity, CategoryCode, CategoryPrivacy, CategorySEO, CategoryPerformance, CategoryMobile, CategoryAccessibility, CategoryQuality, CategoryDomain}

// Label is the human-readable category name.
func (c Category) Label() string {
	switch c {
	case CategoryPerformance:
		return "Performance"
	case CategorySEO:
		return "SEO & sharing"
	case CategoryQuality:
		return "Content & links"
	case CategoryAccessibility:
		return "Accessibility"
	case CategoryMobile:
		return "Mobile & visual"
	case CategoryPrivacy:
		return "Privacy & consent"
	case CategoryDomain:
		return "Email & domain"
	case CategoryCode:
		return "Code & dependencies"
	default:
		return "Security"
	}
}

// Categorized is implemented by checks that do not belong to the security category.
type Categorized interface {
	Category() Category
}

// CategoryOf returns the scoring category of a check (security by default).
func CategoryOf(c Check) Category {
	if cc, ok := c.(Categorized); ok {
		return cc.Category()
	}
	return CategorySecurity
}

// Security weighs most (a leaked .env matters more than a missing favicon),
// then privacy (legal exposure under GDPR/KVKK). Weights are normalised over
// the categories that were actually scanned.
var categoryWeight = map[Category]float64{
	CategorySecurity:      0.28,
	CategoryPrivacy:       0.13,
	CategoryMobile:        0.08,
	CategoryAccessibility: 0.10,
	CategoryPerformance:   0.10,
	CategorySEO:           0.11,
	CategoryQuality:       0.10,
	CategoryDomain:        0.10,
	CategoryCode:          0.20,
}

var severityPenalty = map[Severity]int{
	SeverityCritical: 40,
	SeverityHigh:     20,
	SeverityMedium:   8,
	SeverityLow:      3,
	SeverityInfo:     0,
}

// Verdict is the go/no-go answer of a readiness assessment.
type Verdict string

const (
	VerdictReady      Verdict = "ready"
	VerdictNeedsWork  Verdict = "needs-work"
	VerdictNotReady   Verdict = "not-ready"
	VerdictIncomplete Verdict = "incomplete"
)

// Label is the uppercase verdict shown in reports.
func (v Verdict) Label() string {
	switch v {
	case VerdictReady:
		return "READY"
	case VerdictNeedsWork:
		return "NEEDS WORK"
	case VerdictNotReady:
		return "NOT READY"
	default:
		return "INCOMPLETE"
	}
}

// CategoryScore is the score of one category.
type CategoryScore struct {
	Category Category `json:"category"`
	Label    string   `json:"label"`
	Score    int      `json:"score"`
	Findings int      `json:"findings"`
}

// Readiness is the launch readiness assessment of a report.
type Readiness struct {
	Score      int             `json:"score"`
	Verdict    Verdict         `json:"verdict"`
	Reason     string          `json:"reason"`
	Categories []CategoryScore `json:"categories"`
}

// ComputeReadiness scores a report from 0 to 100. Each category starts at 100
// and loses points per finding by severity; the overall score is the weighted
// average of the categories that were scanned. Any critical finding caps the
// score at 39 and any high finding at 69, so a site with a leaked .env can
// never look "mostly fine" because its SEO is perfect.
func ComputeReadiness(r *Report) Readiness {
	present := make(map[Category]bool)
	for _, c := range r.Checks {
		if c.Status != StatusSkipped && c.Status != StatusNotApplicable { // proves nothing
			present[categoryOrDefault(c.Category)] = true
		}
	}
	penalty := make(map[Category]int)
	count := make(map[Category]int)
	critical, high := 0, 0
	for _, f := range r.Findings {
		cat := categoryOrDefault(f.Category)
		present[cat] = true
		penalty[cat] += severityPenalty[f.Severity]
		count[cat]++
		switch f.Severity {
		case SeverityCritical:
			critical++
		case SeverityHigh:
			high++
		}
	}

	var out Readiness
	var total, weights float64
	for _, cat := range AllCategories {
		if !present[cat] {
			continue
		}
		s := max(0, 100-penalty[cat])
		out.Categories = append(out.Categories, CategoryScore{Category: cat, Label: cat.Label(), Score: s, Findings: count[cat]})
		total += float64(s) * categoryWeight[cat]
		weights += categoryWeight[cat]
	}
	out.Score = 100
	if weights > 0 {
		out.Score = int(math.Round(total / weights))
	}
	if critical > 0 {
		out.Score = min(out.Score, 39)
	} else if high > 0 {
		out.Score = min(out.Score, 69)
	}

	failed := len(r.FailedChecks())
	switch {
	case r.Interrupted:
		out.Verdict, out.Reason = VerdictIncomplete, "the scan was interrupted, so the score covers only part of the site"
	case failed > 0:
		out.Verdict, out.Reason = VerdictIncomplete, fmt.Sprintf("%d check(s) could not run, so the score is not reliable", failed)
	case critical > 0:
		out.Verdict, out.Reason = VerdictNotReady, fmt.Sprintf("%d critical issue(s) must be fixed before launch", critical)
	case out.Score < 50:
		out.Verdict, out.Reason = VerdictNotReady, "too many issues for a safe launch"
	case high > 0:
		out.Verdict, out.Reason = VerdictNeedsWork, fmt.Sprintf("%d high-severity issue(s) should be fixed before launch", high)
	case out.Score < 80:
		out.Verdict, out.Reason = VerdictNeedsWork, "several medium/low issues to clean up"
	default:
		out.Verdict, out.Reason = VerdictReady, "no blocking issues found by the selected checks"
	}
	return out
}

func categoryOrDefault(c Category) Category {
	if c == "" {
		return CategorySecurity
	}
	return c
}
