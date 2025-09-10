package rules

import (
	"context"
	"fmt"
	"strings"

	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/aws"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
)

// GuardDutyEnabledRule checks if GuardDuty is enabled in the region
func GuardDutyEnabledRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	if len(inventory.GuardDutyDetectors) == 0 {
		findings = append(findings, models.Finding{
			ID:          "aws-guardduty-001",
			RuleID:      "GUARDDUTY_ENABLED",
			Title:       "GuardDuty not enabled",
			Description: "GuardDuty threat detection service is not enabled in this region",
			Severity:    "high",
			Category:    "threat-detection",
			ResourceType: "AWS::GuardDuty::Detector",
			ResourceID:   "N/A",
			Provider:    "aws",
			Service:     "guardduty",
			Status:      "open",
			Evidence: map[string]interface{}{
				"detectors_found": 0,
				"recommendation": "Enable GuardDuty threat detection service",
			},
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "automated",
				Steps: []string{
					"Enable GuardDuty detector in the region",
					"Configure data sources (S3, DNS, VPC Flow Logs)",
					"Set up findings export to S3 bucket",
					"Configure notifications for high-severity findings",
				},
				TerraformCode: `
resource "aws_guardduty_detector" "main" {
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  
  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }
}`,
				EstimatedTime: 300000000000, // 5 minutes
				RiskLevel:     "medium",
			},
			Compliance: []models.ComplianceTag{
				{Framework: "CIS", Control: "2.1.3", Version: "1.4.0", Description: "Ensure GuardDuty is enabled"},
				{Framework: "NIST", Control: "DE.CM-7", Version: "1.1", Description: "Monitoring for unauthorized personnel, connections, devices, and software"},
				{Framework: "ISO27001", Control: "A.12.6.1", Version: "2013", Description: "Management of technical vulnerabilities"},
			},
		})
	} else {
		// Check each detector configuration
		for _, detector := range inventory.GuardDutyDetectors {
			if detector.Status != "ENABLED" {
				findings = append(findings, models.Finding{
					ID:          fmt.Sprintf("aws-guardduty-002-%s", detector.DetectorID),
					RuleID:      "GUARDDUTY_DETECTOR_DISABLED",
					Title:       "GuardDuty detector is disabled",
					Description: fmt.Sprintf("GuardDuty detector %s is not enabled", detector.DetectorID),
					Severity:    "high",
					Category:    "threat-detection",
					ResourceType: "AWS::GuardDuty::Detector",
					ResourceID:   detector.DetectorID,
					ResourceRegion: detector.Region,
					Provider:    "aws",
					Service:     "guardduty",
					Status:      "open",
					Evidence: map[string]interface{}{
						"detector_id":     detector.DetectorID,
						"detector_status": detector.Status,
						"region":         detector.Region,
					},
					Remediation: models.RemediationInfo{
						Available:       true,
						AutomationLevel: "automated",
						Steps: []string{
							"Enable the GuardDuty detector",
							"Verify data sources are configured",
						},
						EstimatedTime: 60000000000, // 1 minute
						RiskLevel:     "low",
					},
				})
			}
		}
	}

	return findings
}

// GuardDutyCriticalFindingsRule analyzes critical GuardDuty findings
func GuardDutyCriticalFindingsRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	for _, gdFinding := range inventory.GuardDutyFindings {
		// Focus on high and critical severity findings
		if gdFinding.Severity >= 7.0 {
			severity := "high"
			if gdFinding.Severity >= 8.5 {
				severity = "critical"
			}

			finding := models.Finding{
				ID:          fmt.Sprintf("aws-guardduty-finding-%s", gdFinding.ID),
				RuleID:      "GUARDDUTY_CRITICAL_FINDING",
				Title:       fmt.Sprintf("Critical GuardDuty finding: %s", gdFinding.Title),
				Description: fmt.Sprintf("GuardDuty detected a %s severity threat: %s", severity, gdFinding.Description),
				Severity:    severity,
				Category:    "threat-detection",
				ResourceType: gdFinding.Resource.ResourceType,
				ResourceID:   gdFinding.Resource.InstanceDetails.InstanceID,
				ResourceRegion: gdFinding.Region,
				Provider:    "aws",
				Service:     "guardduty",
				Status:      "open",
				Evidence: map[string]interface{}{
					"guardduty_finding_id": gdFinding.ID,
					"finding_type":        gdFinding.Type,
					"severity_score":      gdFinding.Severity,
					"confidence":          gdFinding.Confidence,
					"created_at":          gdFinding.CreatedAt,
					"updated_at":          gdFinding.UpdatedAt,
				},
				Remediation: getGuardDutyRemediationForType(gdFinding.Type),
				Compliance: []models.ComplianceTag{
					{Framework: "NIST", Control: "DE.AE-1", Version: "1.1", Description: "A baseline of network operations and expected data flows for users and systems is established and managed"},
					{Framework: "NIST", Control: "RS.AN-1", Version: "1.1", Description: "Notifications from detection systems are investigated"},
				},
			}

			// Add specific evidence based on finding type
			if strings.Contains(gdFinding.Type, "Backdoor") {
				finding.Evidence["threat_category"] = "backdoor"
				finding.Evidence["recommended_action"] = "Immediate isolation and investigation required"
			} else if strings.Contains(gdFinding.Type, "CryptoCurrency") {
				finding.Evidence["threat_category"] = "cryptocurrency_mining"
				finding.Evidence["recommended_action"] = "Check for unauthorized mining software"
			} else if strings.Contains(gdFinding.Type, "Trojan") {
				finding.Evidence["threat_category"] = "trojan"
				finding.Evidence["recommended_action"] = "Immediate malware scan and removal"
			}

			// Add network details if available
			if gdFinding.Service.Action.NetworkConnectionAction != nil {
				finding.Evidence["connection_direction"] = gdFinding.Service.Action.NetworkConnectionAction.ConnectionDirection
				finding.Evidence["protocol"] = gdFinding.Service.Action.NetworkConnectionAction.Protocol
				finding.Evidence["blocked"] = gdFinding.Service.Action.NetworkConnectionAction.Blocked
			}

			// Add IP details if available
			if gdFinding.Service.Action.AwsApiCallAction != nil && gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.IPAddressV4 != "" {
				finding.Evidence["source_ip"] = gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.IPAddressV4
				finding.Evidence["source_country"] = gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.Country.CountryName
				finding.Evidence["source_organization"] = gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.Organization.Org
			}

			findings = append(findings, finding)
		}
	}

	return findings
}

// GuardDutyUnusualBehaviorRule identifies unusual behavior patterns
func GuardDutyUnusualBehaviorRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	behaviorPatterns := map[string]int{
		"UnauthorizedAPICall": 0,
		"Reconnaissance":      0,
		"InstanceCredentialExfiltration": 0,
		"CryptoCurrency": 0,
	}

	// Count different types of findings
	for _, gdFinding := range inventory.GuardDutyFindings {
		for pattern := range behaviorPatterns {
			if strings.Contains(gdFinding.Type, pattern) {
				behaviorPatterns[pattern]++
			}
		}
	}

	// Generate findings for unusual patterns
	for pattern, count := range behaviorPatterns {
		if count > 5 { // Threshold for unusual behavior
			severity := "medium"
			if count > 20 {
				severity = "high"
			}

			findings = append(findings, models.Finding{
				ID:          fmt.Sprintf("aws-guardduty-pattern-%s", strings.ToLower(pattern)),
				RuleID:      "GUARDDUTY_UNUSUAL_BEHAVIOR_PATTERN",
				Title:       fmt.Sprintf("Unusual pattern detected: %s", pattern),
				Description: fmt.Sprintf("GuardDuty detected %d instances of %s behavior, indicating potential security concerns", count, pattern),
				Severity:    severity,
				Category:    "threat-detection",
				ResourceType: "AWS::GuardDuty::Finding",
				ResourceID:   "pattern-analysis",
				Provider:    "aws",
				Service:     "guardduty",
				Status:      "open",
				Evidence: map[string]interface{}{
					"pattern_type":     pattern,
					"occurrence_count": count,
					"threshold":        5,
					"recommendation":   "Investigate the root cause of repeated security events",
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "manual",
					Steps: []string{
						"Review all related GuardDuty findings",
						"Investigate affected resources",
						"Check for compromised credentials",
						"Implement additional security controls",
						"Consider isolating affected resources",
					},
					EstimatedTime: 3600000000000, // 1 hour
					RiskLevel:     "high",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "NIST", Control: "DE.AE-3", Version: "1.1", Description: "Event data are collected and correlated from multiple sources and sensors"},
					{Framework: "NIST", Control: "DE.CM-1", Version: "1.1", Description: "The network is monitored to detect potential cybersecurity events"},
				},
			})
		}
	}

	return findings
}

// GuardDutyDataSourcesRule checks if all recommended data sources are enabled
func GuardDutyDataSourcesRule(ctx context.Context, client *aws.Client, inventory *aws.ResourceInventory) []models.Finding {
	var findings []models.Finding

	for _, detector := range inventory.GuardDutyDetectors {
		if detector.Status == "ENABLED" {
			// This would require additional API calls to check data source status
			// For now, we'll create a general recommendation
			findings = append(findings, models.Finding{
				ID:          fmt.Sprintf("aws-guardduty-datasources-%s", detector.DetectorID),
				RuleID:      "GUARDDUTY_DATASOURCES_CONFIGURATION",
				Title:       "Verify GuardDuty data sources configuration",
				Description: "Ensure all recommended GuardDuty data sources are enabled for comprehensive threat detection",
				Severity:    "low",
				Category:    "configuration",
				ResourceType: "AWS::GuardDuty::Detector",
				ResourceID:   detector.DetectorID,
				ResourceRegion: detector.Region,
				Provider:    "aws",
				Service:     "guardduty",
				Status:      "open",
				Evidence: map[string]interface{}{
					"detector_id": detector.DetectorID,
					"recommended_data_sources": []string{
						"VPC Flow Logs",
						"DNS logs", 
						"CloudTrail event logs",
						"S3 data event logs",
						"EKS audit logs",
						"Malware protection for EC2",
					},
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Enable VPC Flow Logs data source",
						"Enable DNS logs data source",
						"Enable S3 protection data source",
						"Enable Kubernetes protection if using EKS",
						"Enable Malware protection for EC2",
					},
					TerraformCode: `
resource "aws_guardduty_detector" "main" {
  enable = true
  
  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }
}`,
					EstimatedTime: 300000000000, // 5 minutes
					RiskLevel:     "low",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.1.3", Version: "1.4.0", Description: "Ensure GuardDuty is enabled"},
				},
			})
		}
	}

	return findings
}

// getGuardDutyRemediationForType returns specific remediation steps based on finding type
func getGuardDutyRemediationForType(findingType string) models.RemediationInfo {
	switch {
	case strings.Contains(findingType, "Backdoor"):
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "manual",
			Steps: []string{
				"Immediately isolate the affected instance",
				"Take forensic snapshots before any changes",
				"Scan for malware and backdoors",
				"Review access logs and audit trails",
				"Rotate all associated credentials",
				"Rebuild instance from clean AMI",
			},
			EstimatedTime: 7200000000000, // 2 hours
			RiskLevel:     "high",
		}
	case strings.Contains(findingType, "CryptoCurrency"):
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "semi-automated",
			Steps: []string{
				"Stop unauthorized mining processes",
				"Scan for cryptocurrency mining software",
				"Check CPU/GPU utilization patterns",
				"Review instance access logs",
				"Update security groups to block mining pools",
				"Implement resource utilization monitoring",
			},
			EstimatedTime: 1800000000000, // 30 minutes
			RiskLevel:     "medium",
		}
	case strings.Contains(findingType, "UnauthorizedAPICall"):
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "semi-automated",
			Steps: []string{
				"Review API call details and source",
				"Check for compromised access keys",
				"Rotate suspicious access keys",
				"Review IAM policies and permissions",
				"Enable CloudTrail logging if not already enabled",
				"Implement API call monitoring alerts",
			},
			EstimatedTime: 1200000000000, // 20 minutes
			RiskLevel:     "medium",
		}
	case strings.Contains(findingType, "Reconnaissance"):
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "manual",
			Steps: []string{
				"Block source IP addresses",
				"Review VPC security groups",
				"Enable VPC Flow Logs if not already enabled",
				"Implement network intrusion detection",
				"Review and harden exposed services",
				"Consider implementing AWS WAF",
			},
			EstimatedTime: 2400000000000, // 40 minutes
			RiskLevel:     "medium",
		}
	default:
		return models.RemediationInfo{
			Available:       true,
			AutomationLevel: "manual",
			Steps: []string{
				"Review GuardDuty finding details",
				"Investigate affected resources",
				"Follow AWS security best practices",
				"Implement appropriate security controls",
			},
			EstimatedTime: 1800000000000, // 30 minutes
			RiskLevel:     "medium",
		}
	}
}