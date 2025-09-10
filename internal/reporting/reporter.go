package reporting

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

type Reporter struct {
	config *config.Config
	logger *logrus.Logger
}

func NewReporter(cfg *config.Config) *Reporter {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &Reporter{
		config: cfg,
		logger: logger,
	}
}

func (r *Reporter) SaveResults(result *models.AssessmentResult, outputPath, format string) error {
	r.logger.Infof("Saving assessment results to %s in %s format", outputPath, format)

	// Ensure output directory exists
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	switch strings.ToLower(format) {
	case "json":
		return r.saveAsJSON(result, outputPath)
	case "yaml", "yml":
		return r.saveAsYAML(result, outputPath)
	case "csv":
		return r.saveAsCSV(result.Findings, outputPath)
	case "html":
		return r.saveAsHTML(result, outputPath)
	default:
		return fmt.Errorf("unsupported format: %s", format)
	}
}

func (r *Reporter) GenerateReport(inputPath, outputPath, format, template string) error {
	r.logger.Infof("Generating %s report from %s", template, inputPath)

	// Load assessment result
	result, err := r.loadAssessmentResult(inputPath)
	if err != nil {
		return fmt.Errorf("failed to load assessment result: %w", err)
	}

	// Generate report based on template type
	report, err := r.generateReportFromTemplate(result, template)
	if err != nil {
		return fmt.Errorf("failed to generate report: %w", err)
	}

	// Save report
	return r.saveReport(report, outputPath, format)
}

func (r *Reporter) saveAsJSON(result *models.AssessmentResult, outputPath string) error {
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func (r *Reporter) saveAsYAML(result *models.AssessmentResult, outputPath string) error {
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := yaml.NewEncoder(file)
	defer encoder.Close()
	return encoder.Encode(result)
}

func (r *Reporter) saveAsCSV(findings []models.Finding, outputPath string) error {
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Write header
	header := []string{
		"ID", "Rule ID", "Title", "Description", "Severity", "Category",
		"Resource Type", "Resource ID", "Resource Name", "Provider", "Service",
		"Status", "First Detected", "Last Seen",
	}
	if err := writer.Write(header); err != nil {
		return err
	}

	// Write findings
	for _, finding := range findings {
		record := []string{
			finding.ID,
			finding.RuleID,
			finding.Title,
			finding.Description,
			finding.Severity,
			finding.Category,
			finding.ResourceType,
			finding.ResourceID,
			finding.ResourceName,
			finding.Provider,
			finding.Service,
			finding.Status,
			finding.FirstDetected.Format(time.RFC3339),
			finding.LastSeen.Format(time.RFC3339),
		}
		if err := writer.Write(record); err != nil {
			return err
		}
	}

	return nil
}

func (r *Reporter) saveAsHTML(result *models.AssessmentResult, outputPath string) error {
	templateStr := r.getHTMLTemplate()
	
	tmpl, err := template.New("report").Parse(templateStr)
	if err != nil {
		return err
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	// Prepare template data
	data := struct {
		Result       *models.AssessmentResult
		GeneratedAt  string
		SeverityData map[string]int
		CategoryData map[string]int
		ProviderData map[string]int
	}{
		Result:       result,
		GeneratedAt:  time.Now().Format("2006-01-02 15:04:05 MST"),
		SeverityData: result.Summary.BySeverity,
		CategoryData: result.Summary.ByCategory,
		ProviderData: result.Summary.ByProvider,
	}

	return tmpl.Execute(file, data)
}

func (r *Reporter) loadAssessmentResult(inputPath string) (*models.AssessmentResult, error) {
	file, err := os.Open(inputPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var result models.AssessmentResult
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&result); err != nil {
		return nil, err
	}

	return &result, nil
}

func (r *Reporter) generateReportFromTemplate(result *models.AssessmentResult, templateType string) (*models.SecurityReport, error) {
	report := &models.SecurityReport{
		ID:          fmt.Sprintf("report-%d", time.Now().Unix()),
		GeneratedAt: time.Now(),
		GeneratedBy: "cloud-security-auditor",
		ReportType:  templateType,
		TimeRange: models.TimeRange{
			Start: result.Timestamp.Add(-24 * time.Hour), // Assume 24h range for demo
			End:   result.Timestamp,
		},
		Scope: models.ReportScope{
			Providers:      []string{result.Provider},
			SeverityLevels: []string{"critical", "high", "medium", "low", "info"},
		},
		Summary: r.generateReportSummary(result),
		Sections: []models.ReportSection{},
		Recommendations: r.generateRecommendations(result),
	}

	switch templateType {
	case "executive":
		report.Title = "Executive Security Summary"
		report.Description = "High-level security assessment summary for executive leadership"
		report.Sections = r.generateExecutiveSections(result)
	case "technical":
		report.Title = "Technical Security Assessment"
		report.Description = "Detailed technical security findings and recommendations"
		report.Sections = r.generateTechnicalSections(result)
	case "compliance":
		report.Title = "Compliance Assessment Report"
		report.Description = "Security compliance status against industry frameworks"
		report.Sections = r.generateComplianceSections(result)
	default:
		return nil, fmt.Errorf("unsupported template type: %s", templateType)
	}

	return report, nil
}

func (r *Reporter) generateReportSummary(result *models.AssessmentResult) models.ReportSummary {
	summary := models.ReportSummary{
		TotalFindings:    result.Summary.TotalFindings,
		SecurityScore:    result.Summary.ComplianceScore,
		ComplianceScores: map[string]float64{},
		TrendAnalysis: models.TrendAnalysis{
			FindingsTrend:      "stable", // Would be calculated from historical data
			SecurityScoreTrend: "stable",
			NewFindings:        result.Summary.TotalFindings,
			ResolvedFindings:   0,
			PercentageChange:   0.0,
		},
	}

	// Get top 5 most critical findings
	sortedFindings := make([]models.Finding, len(result.Findings))
	copy(sortedFindings, result.Findings)
	sort.Slice(sortedFindings, func(i, j int) bool {
		severityOrder := map[string]int{
			"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1,
		}
		return severityOrder[sortedFindings[i].Severity] > severityOrder[sortedFindings[j].Severity]
	})

	if len(sortedFindings) > 5 {
		summary.TopRisks = sortedFindings[:5]
	} else {
		summary.TopRisks = sortedFindings
	}

	// Generate improvement areas
	summary.ImprovementAreas = r.generateImprovementAreas(result)

	// Calculate compliance scores for different frameworks
	summary.ComplianceScores = r.calculateComplianceScores(result)

	return summary
}

func (r *Reporter) generateExecutiveSections(result *models.AssessmentResult) []models.ReportSection {
	return []models.ReportSection{
		{
			ID:          "security-overview",
			Title:       "Security Overview",
			Description: "High-level security posture assessment",
			Type:        "summary",
			Data: map[string]interface{}{
				"total_findings":    result.Summary.TotalFindings,
				"security_score":    result.Summary.ComplianceScore,
				"critical_findings": result.Summary.BySeverity["critical"],
				"high_findings":     result.Summary.BySeverity["high"],
			},
		},
		{
			ID:          "risk-distribution",
			Title:       "Risk Distribution",
			Description: "Distribution of findings by severity and category",
			Type:        "summary",
			Data: map[string]interface{}{
				"by_severity": result.Summary.BySeverity,
				"by_category": result.Summary.ByCategory,
				"by_provider": result.Summary.ByProvider,
			},
			Charts: []models.Chart{
				{
					ID:    "severity-pie",
					Type:  "pie",
					Title: "Findings by Severity",
					Data:  map[string]interface{}{"data": result.Summary.BySeverity},
				},
			},
		},
		{
			ID:          "compliance-status",
			Title:       "Compliance Status",
			Description: "Overall compliance posture",
			Type:        "compliance",
			Data: map[string]interface{}{
				"overall_score": result.Summary.ComplianceScore,
				"frameworks":    r.calculateComplianceScores(result),
			},
		},
	}
}

func (r *Reporter) generateTechnicalSections(result *models.AssessmentResult) []models.ReportSection {
	return []models.ReportSection{
		{
			ID:          "findings-summary",
			Title:       "Findings Summary",
			Description: "Technical summary of all security findings",
			Type:        "findings",
			Data: map[string]interface{}{
				"total_findings": result.Summary.TotalFindings,
				"by_severity":    result.Summary.BySeverity,
				"by_service":     result.Summary.ByService,
			},
		},
		{
			ID:          "critical-findings",
			Title:       "Critical Findings",
			Description: "Detailed analysis of critical security issues",
			Type:        "findings",
			Data: map[string]interface{}{
				"findings": r.filterFindingsBySeverity(result.Findings, "critical"),
			},
		},
		{
			ID:          "high-findings",
			Title:       "High Priority Findings",
			Description: "Detailed analysis of high priority security issues",
			Type:        "findings",
			Data: map[string]interface{}{
				"findings": r.filterFindingsBySeverity(result.Findings, "high"),
			},
		},
		{
			ID:          "remediation-guidance",
			Title:       "Remediation Guidance",
			Description: "Technical guidance for addressing security findings",
			Type:        "findings",
			Data: map[string]interface{}{
				"automated_fixes":     r.countAutomatedFixes(result.Findings),
				"semi_automated_fixes": r.countSemiAutomatedFixes(result.Findings),
				"manual_fixes":        r.countManualFixes(result.Findings),
			},
		},
	}
}

func (r *Reporter) generateComplianceSections(result *models.AssessmentResult) []models.ReportSection {
	return []models.ReportSection{
		{
			ID:          "compliance-overview",
			Title:       "Compliance Overview",
			Description: "Overall compliance status across frameworks",
			Type:        "compliance",
			Data: map[string]interface{}{
				"frameworks": r.calculateComplianceScores(result),
				"total_controls": r.countTotalControls(result.Findings),
				"passed_controls": r.countPassedControls(result.Findings),
			},
		},
		{
			ID:          "cis-compliance",
			Title:       "CIS Benchmark Compliance",
			Description: "Compliance status against CIS benchmarks",
			Type:        "compliance",
			Data: map[string]interface{}{
				"findings": r.filterFindingsByFramework(result.Findings, "CIS"),
			},
		},
		{
			ID:          "nist-compliance",
			Title:       "NIST Framework Compliance",
			Description: "Compliance status against NIST framework",
			Type:        "compliance",
			Data: map[string]interface{}{
				"findings": r.filterFindingsByFramework(result.Findings, "NIST"),
			},
		},
	}
}

func (r *Reporter) generateRecommendations(result *models.AssessmentResult) []models.Recommendation {
	recommendations := []models.Recommendation{}

	// High-level recommendations based on findings
	if result.Summary.BySeverity["critical"] > 0 {
		recommendations = append(recommendations, models.Recommendation{
			ID:          "critical-findings",
			Title:       "Address Critical Security Findings",
			Description: fmt.Sprintf("Immediately address %d critical security findings", result.Summary.BySeverity["critical"]),
			Priority:    "critical",
			Category:    "security",
			Effort:      "high",
			Impact:      "high",
			Timeline:    "immediate",
		})
	}

	if result.Summary.BySeverity["high"] > 5 {
		recommendations = append(recommendations, models.Recommendation{
			ID:          "high-findings",
			Title:       "Prioritize High-Risk Issues",
			Description: fmt.Sprintf("Address %d high-priority security findings within 30 days", result.Summary.BySeverity["high"]),
			Priority:    "high",
			Category:    "security",
			Effort:      "medium",
			Impact:      "high",
			Timeline:    "30 days",
		})
	}

	if result.Summary.ComplianceScore < 80 {
		recommendations = append(recommendations, models.Recommendation{
			ID:          "compliance-improvement",
			Title:       "Improve Overall Compliance Posture",
			Description: fmt.Sprintf("Current compliance score is %.1f%%. Implement security controls to achieve 90%% compliance", result.Summary.ComplianceScore),
			Priority:    "medium",
			Category:    "compliance",
			Effort:      "high",
			Impact:      "medium",
			Timeline:    "90 days",
		})
	}

	return recommendations
}

func (r *Reporter) saveReport(report *models.SecurityReport, outputPath, format string) error {
	switch strings.ToLower(format) {
	case "json":
		return r.saveReportAsJSON(report, outputPath)
	case "html":
		return r.saveReportAsHTML(report, outputPath)
	case "yaml", "yml":
		return r.saveReportAsYAML(report, outputPath)
	default:
		return fmt.Errorf("unsupported report format: %s", format)
	}
}

func (r *Reporter) saveReportAsJSON(report *models.SecurityReport, outputPath string) error {
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func (r *Reporter) saveReportAsHTML(report *models.SecurityReport, outputPath string) error {
	templateStr := r.getReportHTMLTemplate()
	
	tmpl, err := template.New("security-report").Parse(templateStr)
	if err != nil {
		return err
	}

	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	return tmpl.Execute(file, report)
}

func (r *Reporter) saveReportAsYAML(report *models.SecurityReport, outputPath string) error {
	file, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := yaml.NewEncoder(file)
	defer encoder.Close()
	return encoder.Encode(report)
}

// Helper functions

func (r *Reporter) generateImprovementAreas(result *models.AssessmentResult) []string {
	areas := []string{}

	if result.Summary.BySeverity["critical"] > 0 {
		areas = append(areas, "Critical Security Vulnerabilities")
	}
	if result.Summary.ByCategory["encryption"] > 0 {
		areas = append(areas, "Data Encryption")
	}
	if result.Summary.ByCategory["access"] > 0 {
		areas = append(areas, "Access Control Management")
	}
	if result.Summary.ByCategory["network"] > 0 {
		areas = append(areas, "Network Security")
	}
	if result.Summary.ByCategory["logging"] > 0 {
		areas = append(areas, "Audit Logging and Monitoring")
	}

	return areas
}

func (r *Reporter) calculateComplianceScores(result *models.AssessmentResult) map[string]float64 {
	scores := make(map[string]float64)
	
	// Simplified compliance scoring
	frameworks := []string{"CIS", "NIST", "ISO27001", "SOC2", "PCI-DSS"}
	
	for _, framework := range frameworks {
		frameworkFindings := r.filterFindingsByFramework(result.Findings, framework)
		if len(frameworkFindings) > 0 {
			// Simple scoring: fewer findings = higher score
			score := 100.0 - float64(len(frameworkFindings)*10)
			if score < 0 {
				score = 0
			}
			scores[framework] = score
		} else {
			scores[framework] = 100.0
		}
	}
	
	return scores
}

func (r *Reporter) filterFindingsBySeverity(findings []models.Finding, severity string) []models.Finding {
	var filtered []models.Finding
	for _, finding := range findings {
		if finding.Severity == severity {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func (r *Reporter) filterFindingsByFramework(findings []models.Finding, framework string) []models.Finding {
	var filtered []models.Finding
	for _, finding := range findings {
		for _, compliance := range finding.Compliance {
			if compliance.Framework == framework {
				filtered = append(filtered, finding)
				break
			}
		}
	}
	return filtered
}

func (r *Reporter) countAutomatedFixes(findings []models.Finding) int {
	count := 0
	for _, finding := range findings {
		if finding.Remediation.AutomationLevel == "automated" {
			count++
		}
	}
	return count
}

func (r *Reporter) countSemiAutomatedFixes(findings []models.Finding) int {
	count := 0
	for _, finding := range findings {
		if finding.Remediation.AutomationLevel == "semi-automated" {
			count++
		}
	}
	return count
}

func (r *Reporter) countManualFixes(findings []models.Finding) int {
	count := 0
	for _, finding := range findings {
		if finding.Remediation.AutomationLevel == "manual" {
			count++
		}
	}
	return count
}

func (r *Reporter) countTotalControls(findings []models.Finding) int {
	controls := make(map[string]bool)
	for _, finding := range findings {
		for _, compliance := range finding.Compliance {
			key := fmt.Sprintf("%s-%s", compliance.Framework, compliance.Control)
			controls[key] = true
		}
	}
	return len(controls)
}

func (r *Reporter) countPassedControls(findings []models.Finding) int {
	// Simplified: assume controls without findings are passing
	// In practice, this would require more sophisticated logic
	totalControls := r.countTotalControls(findings)
	failedControls := len(findings)
	passed := totalControls - failedControls
	if passed < 0 {
		passed = 0
	}
	return passed
}

func (r *Reporter) getHTMLTemplate() string {
	return `<!DOCTYPE html>
<html>
<head>
    <title>Security Assessment Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { text-align: center; margin-bottom: 30px; }
        .summary { background: #f5f5f5; padding: 20px; border-radius: 5px; }
        .finding { border-left: 4px solid #e74c3c; padding: 10px; margin: 10px 0; }
        .finding.critical { border-color: #c0392b; }
        .finding.high { border-color: #e74c3c; }
        .finding.medium { border-color: #f39c12; }
        .finding.low { border-color: #27ae60; }
        .charts { display: flex; gap: 20px; margin: 20px 0; }
        .chart { flex: 1; text-align: center; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Security Assessment Report</h1>
        <p>Generated: {{.GeneratedAt}}</p>
        <p>Assessment ID: {{.Result.ID}}</p>
    </div>

    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Total Findings:</strong> {{.Result.Summary.TotalFindings}}</p>
        <p><strong>Security Score:</strong> {{printf "%.1f" .Result.Summary.ComplianceScore}}%</p>
        <p><strong>Duration:</strong> {{.Result.Duration}}</p>
    </div>

    <div class="charts">
        <div class="chart">
            <h3>By Severity</h3>
            {{range $severity, $count := .SeverityData}}
            <p>{{$severity}}: {{$count}}</p>
            {{end}}
        </div>
        <div class="chart">
            <h3>By Category</h3>
            {{range $category, $count := .CategoryData}}
            <p>{{$category}}: {{$count}}</p>
            {{end}}
        </div>
    </div>

    <h2>Findings</h2>
    {{range .Result.Findings}}
    <div class="finding {{.Severity}}">
        <h3>{{.Title}}</h3>
        <p><strong>Severity:</strong> {{.Severity}} | <strong>Category:</strong> {{.Category}}</p>
        <p>{{.Description}}</p>
        <p><strong>Resource:</strong> {{.ResourceType}} - {{.ResourceID}}</p>
        {{if .Remediation.Available}}
        <p><strong>Remediation:</strong> {{.Remediation.AutomationLevel}}</p>
        {{end}}
    </div>
    {{end}}
</body>
</html>`
}

func (r *Reporter) getReportHTMLTemplate() string {
	return `<!DOCTYPE html>
<html>
<head>
    <title>{{.Title}}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .header { text-align: center; margin-bottom: 30px; }
        .section { margin: 30px 0; }
        .recommendation { background: #e8f6ff; padding: 15px; border-radius: 5px; margin: 10px 0; }
        .recommendation.critical { background: #ffebee; }
        .recommendation.high { background: #fff3e0; }
    </style>
</head>
<body>
    <div class="header">
        <h1>{{.Title}}</h1>
        <p>{{.Description}}</p>
        <p>Generated: {{.GeneratedAt.Format "2006-01-02 15:04:05"}}</p>
    </div>

    <div class="section">
        <h2>Executive Summary</h2>
        <p><strong>Total Findings:</strong> {{.Summary.TotalFindings}}</p>
        <p><strong>Security Score:</strong> {{printf "%.1f" .Summary.SecurityScore}}%</p>
    </div>

    {{range .Sections}}
    <div class="section">
        <h2>{{.Title}}</h2>
        <p>{{.Description}}</p>
    </div>
    {{end}}

    <div class="section">
        <h2>Recommendations</h2>
        {{range .Recommendations}}
        <div class="recommendation {{.Priority}}">
            <h3>{{.Title}}</h3>
            <p>{{.Description}}</p>
            <p><strong>Priority:</strong> {{.Priority}} | <strong>Timeline:</strong> {{.Timeline}}</p>
        </div>
        {{end}}
    </div>
</body>
</html>`
}