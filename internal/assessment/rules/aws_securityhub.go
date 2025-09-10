package rules

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/aws"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
)

// SecurityHubEnabledRule checks if Security Hub is enabled in the region
func SecurityHubEnabledRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	if len(inventory.SecurityHubs) == 0 {
		findings = append(findings, models.Finding{
			ID:          "aws-securityhub-001",
			RuleID:      "SECURITY_HUB_ENABLED",
			Title:       "AWS Security Hub not enabled",
			Description: "AWS Security Hub centralized security findings management is not enabled in this region",
			Severity:    "high",
			Category:    "compliance",
			ResourceType: "AWS::SecurityHub::Hub",
			ResourceID:   "N/A",
			Provider:    "aws",
			Service:     "securityhub",
			Status:      "open",
			Evidence: map[string]interface{}{
				"security_hubs_found": 0,
				"recommendation":      "Enable AWS Security Hub for centralized security posture management",
				"benefits": []string{
					"Centralized security findings from multiple AWS security services",
					"Compliance status tracking against industry standards",
					"Automated security checks across AWS resources",
					"Integration with third-party security tools",
				},
			},
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "automated",
				Steps: []string{
					"Enable AWS Security Hub in the region",
					"Subscribe to security standards (AWS Foundational, CIS, PCI DSS)",
					"Enable automatic security checks",
					"Configure findings aggregation",
					"Set up notifications for critical findings",
				},
				TerraformCode: `
resource "aws_securityhub_account" "main" {
  enable_default_standards = true
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
}

resource "aws_securityhub_standards_subscription" "aws_foundational" {
  standards_arn = "arn:aws:securityhub:::ruleset/finding-format/aws-foundational-security-standard/v/1.2.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:::ruleset/finding-format/cis-aws-foundations-benchmark/v/1.2.0"
  depends_on    = [aws_securityhub_account.main]
}`,
				EstimatedTime: 600000000000, // 10 minutes
				RiskLevel:     "medium",
			},
			Compliance: []models.ComplianceTag{
				{Framework: "CIS", Control: "2.1.4", Version: "1.4.0", Description: "Ensure Security Hub is enabled"},
				{Framework: "NIST", Control: "DE.CM-8", Version: "1.1", Description: "Vulnerability scans are performed"},
				{Framework: "ISO27001", Control: "A.12.6.1", Version: "2013", Description: "Management of technical vulnerabilities"},
				{Framework: "SOC2", Control: "CC7.1", Version: "2017", Description: "The entity uses detection and monitoring procedures to identify security incidents"},
			},
		})
	}

	return findings
}

// SecurityHubCriticalFindingsRule analyzes critical Security Hub findings
func SecurityHubCriticalFindingsRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	for _, shFinding := range inventory.SecurityHubFindings {
		// Focus on critical and high severity findings
		if shFinding.Severity.Label == "CRITICAL" || shFinding.Severity.Label == "HIGH" {
			finding := models.Finding{
				ID:          fmt.Sprintf("aws-securityhub-finding-%s", shFinding.ID),
				RuleID:      "SECURITY_HUB_CRITICAL_FINDING",
				Title:       fmt.Sprintf("Critical Security Hub finding: %s", shFinding.Title),
				Description: fmt.Sprintf("Security Hub detected a %s severity compliance violation: %s", strings.ToLower(shFinding.Severity.Label), shFinding.Description),
				Severity:    strings.ToLower(shFinding.Severity.Label),
				Category:    "compliance",
				ResourceType: getResourceTypeFromFindings(shFinding.Resources),
				ResourceID:   getResourceIDFromFindings(shFinding.Resources),
				ResourceRegion: shFinding.Region,
				Provider:    "aws",
				Service:     "securityhub",
				Status:      "open",
				Evidence: map[string]interface{}{
					"security_hub_finding_id": shFinding.ID,
					"product_name":           shFinding.ProductName,
					"company_name":           shFinding.CompanyName,
					"generator_id":           shFinding.GeneratorID,
					"severity_normalized":    shFinding.Severity.Normalized,
					"confidence":             shFinding.Confidence,
					"criticality":            shFinding.Criticality,
					"workflow_state":         shFinding.WorkflowState,
					"record_state":           shFinding.RecordState,
					"first_observed":         shFinding.FirstObservedAt,
					"last_observed":          shFinding.LastObservedAt,
				},
				Remediation: getSecurityHubRemediationForCompliance(shFinding.Compliance),
				Compliance: convertSecurityHubComplianceToTags(shFinding.Compliance),
			}

			// Add compliance-specific evidence
			if shFinding.Compliance.Status != "" {
				finding.Evidence["compliance_status"] = shFinding.Compliance.Status
				finding.Evidence["related_requirements"] = shFinding.Compliance.RelatedRequirements
			}

			// Add remediation information from the finding
			if shFinding.Remediation.Recommendation.Text != "" {
				finding.Evidence["security_hub_recommendation"] = shFinding.Remediation.Recommendation.Text
			}
			if shFinding.Remediation.Recommendation.URL != "" {
				finding.Evidence["remediation_url"] = shFinding.Remediation.Recommendation.URL
			}

			findings = append(findings, finding)
		}
	}

	return findings
}

// SecurityHubComplianceScoreRule analyzes overall compliance posture
func SecurityHubComplianceScoreRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	if len(inventory.SecurityHubFindings) == 0 {
		return findings
	}

	// Analyze compliance status distribution
	complianceStats := map[string]int{
		"PASSED":     0,
		"FAILED":     0,
		"WARNING":    0,
		"NOT_AVAILABLE": 0,
	}

	frameworkStats := make(map[string]map[string]int)
	
	for _, finding := range inventory.SecurityHubFindings {
		status := finding.Compliance.Status
		if status != "" {
			complianceStats[status]++
		}

		// Track by framework
		for _, standard := range finding.Compliance.AssociatedStandards {
			if frameworkStats[standard.StandardsID] == nil {
				frameworkStats[standard.StandardsID] = make(map[string]int)
			}
			frameworkStats[standard.StandardsID][status]++
		}
	}

	total := complianceStats["PASSED"] + complianceStats["FAILED"] + complianceStats["WARNING"]
	if total > 0 {
		complianceScore := float64(complianceStats["PASSED"]) / float64(total) * 100
		
		severity := "info"
		if complianceScore < 70 {
			severity = "high"
		} else if complianceScore < 85 {
			severity = "medium"
		} else if complianceScore < 95 {
			severity = "low"
		}

		findings = append(findings, models.Finding{
			ID:          "aws-securityhub-compliance-score",
			RuleID:      "SECURITY_HUB_COMPLIANCE_SCORE",
			Title:       fmt.Sprintf("Security Hub compliance score: %.1f%%", complianceScore),
			Description: fmt.Sprintf("Overall Security Hub compliance score is %.1f%% (%d passed, %d failed, %d warnings out of %d total checks)", complianceScore, complianceStats["PASSED"], complianceStats["FAILED"], complianceStats["WARNING"], total),
			Severity:    severity,
			Category:    "compliance",
			ResourceType: "AWS::SecurityHub::Finding",
			ResourceID:   "compliance-analysis",
			Provider:    "aws",
			Service:     "securityhub",
			Status:      "open",
			Evidence: map[string]interface{}{
				"compliance_score":    complianceScore,
				"total_checks":       total,
				"passed_checks":      complianceStats["PASSED"],
				"failed_checks":      complianceStats["FAILED"],
				"warning_checks":     complianceStats["WARNING"],
				"framework_breakdown": frameworkStats,
				"threshold_excellent": 95,
				"threshold_good":     85,
				"threshold_acceptable": 70,
			},
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "manual",
				Steps: []string{
					"Review failed compliance checks in Security Hub console",
					"Prioritize fixes for critical and high severity findings",
					"Implement automated remediation for common issues",
					"Set up regular compliance monitoring and reporting",
					"Create action plans for systematic improvement",
				},
				EstimatedTime: 3600000000000, // 1 hour
				RiskLevel:     "medium",
			},
			Compliance: []models.ComplianceTag{
				{Framework: "NIST", Control: "ID.GV-1", Version: "1.1", Description: "Organizational cybersecurity policy is established and communicated"},
				{Framework: "ISO27001", Control: "A.5.1.1", Version: "2013", Description: "Information security policy"},
			},
		})
	}

	return findings
}

// SecurityHubStalesFindingsRule identifies findings that haven't been updated recently
func SecurityHubStaleFindingsRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	staleThreshold := time.Now().AddDate(0, 0, -30) // 30 days
	staleCount := 0

	for _, finding := range inventory.SecurityHubFindings {
		if finding.LastObservedAt.Before(staleThreshold) && finding.RecordState == "ACTIVE" {
			staleCount++
		}
	}

	if staleCount > 0 {
		severity := "low"
		if staleCount > 50 {
			severity = "medium"
		}

		findings = append(findings, models.Finding{
			ID:          "aws-securityhub-stale-findings",
			RuleID:      "SECURITY_HUB_STALE_FINDINGS",
			Title:       fmt.Sprintf("%d stale Security Hub findings detected", staleCount),
			Description: fmt.Sprintf("Found %d Security Hub findings that haven't been updated in over 30 days but are still marked as active", staleCount),
			Severity:    severity,
			Category:    "operational",
			ResourceType: "AWS::SecurityHub::Finding",
			ResourceID:   "stale-findings-analysis",
			Provider:    "aws",
			Service:     "securityhub",
			Status:      "open",
			Evidence: map[string]interface{}{
				"stale_findings_count": staleCount,
				"stale_threshold_days": 30,
				"recommendation":       "Review and update or archive stale findings",
			},
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "semi-automated",
				Steps: []string{
					"Review stale findings in Security Hub console",
					"Verify if issues are still relevant",
					"Update workflow status for resolved issues",
					"Archive findings that are no longer applicable",
					"Implement automated finding lifecycle management",
				},
				EstimatedTime: 1800000000000, // 30 minutes
				RiskLevel:     "low",
			},
		})
	}

	return findings
}

// SecurityHubIntegrationsRule checks for important service integrations
func SecurityHubIntegrationsRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	if len(inventory.SecurityHubs) == 0 {
		return findings
	}

	// Check if GuardDuty findings are present (indicates integration)
	guardDutyIntegrated := false
	configIntegrated := false
	inspectorIntegrated := false

	for _, finding := range inventory.SecurityHubFindings {
		switch finding.ProductName {
		case "GuardDuty":
			guardDutyIntegrated = true
		case "Config":
			configIntegrated = true
		case "Inspector":
			inspectorIntegrated = true
		}
	}

	integrationChecks := map[string]bool{
		"GuardDuty": guardDutyIntegrated,
		"Config":    configIntegrated,
		"Inspector": inspectorIntegrated,
	}

	for service, integrated := range integrationChecks {
		if !integrated {
			findings = append(findings, models.Finding{
				ID:          fmt.Sprintf("aws-securityhub-integration-%s", strings.ToLower(service)),
				RuleID:      "SECURITY_HUB_SERVICE_INTEGRATION",
				Title:       fmt.Sprintf("Security Hub %s integration not detected", service),
				Description: fmt.Sprintf("AWS %s integration with Security Hub is not active or configured", service),
				Severity:    "medium",
				Category:    "configuration",
				ResourceType: "AWS::SecurityHub::Hub",
				ResourceID:   fmt.Sprintf("%s-integration", strings.ToLower(service)),
				Provider:    "aws",
				Service:     "securityhub",
				Status:      "open",
				Evidence: map[string]interface{}{
					"missing_integration": service,
					"integration_benefits": getIntegrationBenefits(service),
				},
				Remediation: getIntegrationRemediation(service),
				Compliance: []models.ComplianceTag{
					{Framework: "NIST", Control: "DE.CM-7", Version: "1.1", Description: "Monitoring for unauthorized personnel, connections, devices, and software"},
				},
			})
		}
	}

	return findings
}

// Helper functions

func getResourceTypeFromFindings(resources []models.SecurityHubResource) string {
	if len(resources) > 0 {
		return resources[0].Type
	}
	return "Unknown"
}

func getResourceIDFromFindings(resources []models.SecurityHubResource) string {
	if len(resources) > 0 {
		return resources[0].ID
	}
	return "Unknown"
}

func convertSecurityHubComplianceToTags(compliance models.SecurityHubCompliance) []models.ComplianceTag {
	var tags []models.ComplianceTag
	
	for _, req := range compliance.RelatedRequirements {
		// Parse requirement strings to extract framework info
		// This is a simplified parser - in reality, you'd need more sophisticated parsing
		if strings.Contains(req, "CIS") {
			tags = append(tags, models.ComplianceTag{
				Framework: "CIS",
				Control:   req,
				Version:   "1.4.0",
				Description: "CIS AWS Foundations Benchmark",
			})
		} else if strings.Contains(req, "NIST") {
			tags = append(tags, models.ComplianceTag{
				Framework: "NIST",
				Control:   req,
				Version:   "1.1",
				Description: "NIST Cybersecurity Framework",
			})
		} else if strings.Contains(req, "PCI") {
			tags = append(tags, models.ComplianceTag{
				Framework: "PCI-DSS",
				Control:   req,
				Version:   "3.2.1",
				Description: "Payment Card Industry Data Security Standard",
			})
		}
	}

	return tags
}

func getSecurityHubRemediationForCompliance(compliance models.SecurityHubCompliance) models.RemediationInfo {
	steps := []string{
		"Review the specific compliance requirement",
		"Assess current configuration against the standard",
		"Implement necessary configuration changes",
		"Verify compliance after changes",
		"Document the remediation process",
	}

	if compliance.Status == "FAILED" {
		steps = append([]string{"URGENT: This is a failed compliance check"}, steps...)
	}

	return models.RemediationInfo{
		Available:       true,
		AutomationLevel: "semi-automated",
		Steps:           steps,
		EstimatedTime:   1800000000000, // 30 minutes
		RiskLevel:       "medium",
	}
}

func getIntegrationBenefits(service string) []string {
	switch service {
	case "GuardDuty":
		return []string{
			"Threat detection findings centralized in Security Hub",
			"Correlation with other security findings",
			"Automated threat response workflows",
		}
	case "Config":
		return []string{
			"Configuration compliance findings in Security Hub",
			"Historical configuration change tracking",
			"Automated compliance monitoring",
		}
	case "Inspector":
		return []string{
			"Application vulnerability findings in Security Hub",
			"Container image vulnerability scanning",
			"EC2 instance vulnerability assessment",
		}
	default:
		return []string{"Enhanced security posture visibility"}
	}
}

func getIntegrationRemediation(service string) models.RemediationInfo {
	switch service {
	case "GuardDuty":
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "automated",
			Steps: []string{
				"Enable GuardDuty in the region",
				"GuardDuty will automatically integrate with Security Hub",
				"Verify findings appear in Security Hub console",
			},
			TerraformCode: `
resource "aws_guardduty_detector" "main" {
  enable = true
}

resource "aws_securityhub_product_subscription" "guardduty" {
  product_arn = "arn:aws:securityhub:${data.aws_region.current.name}::product/aws/guardduty"
  depends_on  = [aws_guardduty_detector.main]
}`,
			EstimatedTime: 300000000000, // 5 minutes
			RiskLevel:     "low",
		}
	case "Config":
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "automated",
			Steps: []string{
				"Enable AWS Config in the region",
				"AWS Config will automatically integrate with Security Hub",
				"Configure Config rules for compliance monitoring",
			},
			EstimatedTime: 600000000000, // 10 minutes
			RiskLevel:     "low",
		}
	case "Inspector":
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "automated",
			Steps: []string{
				"Enable Amazon Inspector V2",
				"Configure ECR and EC2 scanning",
				"Inspector will automatically integrate with Security Hub",
			},
			EstimatedTime: 300000000000, // 5 minutes
			RiskLevel:     "low",
		}
	default:
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "manual",
			Steps: []string{
				"Review Security Hub integrations documentation",
				"Enable the required service",
				"Configure integration with Security Hub",
			},
			EstimatedTime: 900000000000, // 15 minutes
			RiskLevel:     "low",
		}
	}
}