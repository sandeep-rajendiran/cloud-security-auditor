package assessment

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/aws"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/azure"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/gcp"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
)

type MultiCloudAssessor struct {
	config   *config.Config
	logger   *logrus.Logger
	rules    []models.SecurityRule
	awsClient    *aws.Client
	azureClient  *azure.Client
	gcpClient    *gcp.Client
}

type QuickScanner struct {
	config *config.Config
	logger *logrus.Logger
	assessor *MultiCloudAssessor
}

func NewMultiCloudAssessor(cfg *config.Config) *MultiCloudAssessor {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	assessor := &MultiCloudAssessor{
		config: cfg,
		logger: logger,
		rules:  loadSecurityRules(),
	}

	return assessor
}

func NewQuickScanner(cfg *config.Config) *QuickScanner {
	return &QuickScanner{
		config:   cfg,
		logger:   logrus.New(),
		assessor: NewMultiCloudAssessor(cfg),
	}
}

func (a *MultiCloudAssessor) RunAssessment(ctx context.Context, providers []string) (*models.AssessmentResult, error) {
	a.logger.Info("Starting multi-cloud security assessment")
	
	result := &models.AssessmentResult{
		ID:        fmt.Sprintf("assessment-%d", time.Now().Unix()),
		Timestamp: time.Now(),
		Findings:  []models.Finding{},
		Summary: models.AssessmentSummary{
			BySeverity: make(map[string]int),
			ByCategory: make(map[string]int),
			ByProvider: make(map[string]int),
			ByService:  make(map[string]int),
		},
		Metadata: make(map[string]string),
		Status:   "running",
	}

	startTime := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var allFindings []models.Finding

	// Run assessments for each provider in parallel
	for _, provider := range providers {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			
			findings, err := a.assessProvider(ctx, p)
			if err != nil {
				a.logger.Errorf("Failed to assess provider %s: %v", p, err)
				return
			}

			mu.Lock()
			allFindings = append(allFindings, findings...)
			mu.Unlock()
		}(provider)
	}

	wg.Wait()
	
	// Aggregate results
	result.Findings = allFindings
	result.Duration = time.Since(startTime)
	result.Status = "completed"
	
	// Update summary
	a.updateSummary(result)
	
	a.logger.Infof("Assessment completed in %v. Found %d findings", result.Duration, len(result.Findings))
	return result, nil
}

func (a *MultiCloudAssessor) assessProvider(ctx context.Context, provider string) ([]models.Finding, error) {
	switch provider {
	case "aws":
		return a.assessAWS(ctx)
	case "azure":
		return a.assessAzure(ctx)
	case "gcp":
		return a.assessGCP(ctx)
	default:
		return nil, fmt.Errorf("unsupported provider: %s", provider)
	}
}

func (a *MultiCloudAssessor) assessAWS(ctx context.Context) ([]models.Finding, error) {
	a.logger.Info("Starting AWS assessment")
	
	// Initialize AWS client if not already done
	if a.awsClient == nil {
		client, err := aws.NewClient(&a.config.AWS)
		if err != nil {
			return nil, fmt.Errorf("failed to create AWS client: %w", err)
		}
		a.awsClient = client
	}

	// Get resource inventory
	inventory, err := a.awsClient.GetResourceInventory(ctx, a.config.AWS.Regions)
	if err != nil {
		return nil, fmt.Errorf("failed to get AWS resource inventory: %w", err)
	}

	var findings []models.Finding

	// Run AWS-specific security checks
	findings = append(findings, a.checkAWSEC2Security(inventory.EC2Instances)...)
	findings = append(findings, a.checkAWSS3Security(inventory.S3Buckets)...)
	findings = append(findings, a.checkAWSIAMSecurity(inventory.IAMUsers, inventory.IAMRoles)...)
	findings = append(findings, a.checkAWSNetworkSecurity(inventory.SecurityGroups)...)
	findings = append(findings, a.checkAWSRDSSecurity(inventory.RDSInstances)...)
	findings = append(findings, a.checkAWSCloudTrailSecurity(inventory.CloudTrails)...)

	a.logger.Infof("AWS assessment completed. Found %d findings", len(findings))
	return findings, nil
}

func (a *MultiCloudAssessor) assessAzure(ctx context.Context) ([]models.Finding, error) {
	a.logger.Info("Starting Azure assessment")
	
	// Initialize Azure client if not already done
	if a.azureClient == nil {
		client, err := azure.NewClient(&a.config.Azure)
		if err != nil {
			return nil, fmt.Errorf("failed to create Azure client: %w", err)
		}
		a.azureClient = client
	}

	// Placeholder for Azure-specific assessments
	var findings []models.Finding
	
	// Add sample Azure finding for demonstration
	finding := models.Finding{
		ID:             fmt.Sprintf("azure-demo-%d", time.Now().Unix()),
		RuleID:         "AZURE-001",
		Title:          "Azure Assessment Demo",
		Description:    "This is a demonstration finding for Azure assessment",
		Severity:       "info",
		Category:       "demo",
		ResourceType:   "azure.demo",
		Provider:       "azure",
		Service:        "demo",
		Status:         "open",
		Evidence:       make(map[string]interface{}),
		FirstDetected:  time.Now(),
		LastSeen:       time.Now(),
	}
	findings = append(findings, finding)

	a.logger.Infof("Azure assessment completed. Found %d findings", len(findings))
	return findings, nil
}

func (a *MultiCloudAssessor) assessGCP(ctx context.Context) ([]models.Finding, error) {
	a.logger.Info("Starting GCP assessment")
	
	// Initialize GCP client if not already done
	if a.gcpClient == nil {
		client, err := gcp.NewClient(&a.config.GCP)
		if err != nil {
			return nil, fmt.Errorf("failed to create GCP client: %w", err)
		}
		a.gcpClient = client
	}

	// Placeholder for GCP-specific assessments
	var findings []models.Finding
	
	// Add sample GCP finding for demonstration
	finding := models.Finding{
		ID:             fmt.Sprintf("gcp-demo-%d", time.Now().Unix()),
		RuleID:         "GCP-001",
		Title:          "GCP Assessment Demo",
		Description:    "This is a demonstration finding for GCP assessment",
		Severity:       "info",
		Category:       "demo",
		ResourceType:   "gcp.demo",
		Provider:       "gcp",
		Service:        "demo",
		Status:         "open",
		Evidence:       make(map[string]interface{}),
		FirstDetected:  time.Now(),
		LastSeen:       time.Now(),
	}
	findings = append(findings, finding)

	a.logger.Infof("GCP assessment completed. Found %d findings", len(findings))
	return findings, nil
}

// AWS Security Checks

func (a *MultiCloudAssessor) checkAWSEC2Security(instances []models.EC2Instance) []models.Finding {
	var findings []models.Finding

	for _, instance := range instances {
		// Check for instances without proper tags
		if len(instance.Tags) == 0 {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-ec2-tags-%s", instance.InstanceID),
				RuleID:         "AWS-EC2-001",
				Title:          "EC2 Instance Missing Tags",
				Description:    "EC2 instance does not have any tags for proper resource management",
				Severity:       "medium",
				Category:       "governance",
				ResourceType:   "aws.ec2.instance",
				ResourceID:     instance.InstanceID,
				ResourceName:   instance.InstanceID,
				ResourceRegion: instance.Region,
				Provider:       "aws",
				Service:        "ec2",
				Status:         "open",
				Evidence: map[string]interface{}{
					"instance_id":   instance.InstanceID,
					"instance_type": instance.InstanceType,
					"region":        instance.Region,
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.8", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}

		// Check for instances with public IP
		if instance.PublicIP != "" {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-ec2-public-%s", instance.InstanceID),
				RuleID:         "AWS-EC2-002",
				Title:          "EC2 Instance Has Public IP",
				Description:    "EC2 instance has a public IP address which may expose it to internet-based attacks",
				Severity:       "high",
				Category:       "network",
				ResourceType:   "aws.ec2.instance",
				ResourceID:     instance.InstanceID,
				ResourceName:   instance.InstanceID,
				ResourceRegion: instance.Region,
				Provider:       "aws",
				Service:        "ec2",
				Status:         "open",
				Evidence: map[string]interface{}{
					"instance_id": instance.InstanceID,
					"public_ip":   instance.PublicIP,
					"vpc_id":      instance.VpcID,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "semi-automated",
					Steps: []string{
						"Review if public IP is necessary",
						"Consider using NAT Gateway for outbound internet access",
						"Remove public IP if not required",
					},
					RiskLevel: "medium",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "4.1", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}
	}

	return findings
}

func (a *MultiCloudAssessor) checkAWSS3Security(buckets []models.S3Bucket) []models.Finding {
	var findings []models.Finding

	for _, bucket := range buckets {
		// Check for unencrypted buckets
		if !bucket.Encrypted {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-s3-encryption-%s", bucket.Name),
				RuleID:         "AWS-S3-001",
				Title:          "S3 Bucket Not Encrypted",
				Description:    "S3 bucket does not have encryption enabled, data may be stored in plaintext",
				Severity:       "high",
				Category:       "encryption",
				ResourceType:   "aws.s3.bucket",
				ResourceID:     bucket.Name,
				ResourceName:   bucket.Name,
				ResourceRegion: bucket.Region,
				Provider:       "aws",
				Service:        "s3",
				Status:         "open",
				Evidence: map[string]interface{}{
					"bucket_name": bucket.Name,
					"encrypted":   bucket.Encrypted,
					"region":      bucket.Region,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Enable server-side encryption on S3 bucket",
						"Choose appropriate encryption method (SSE-S3, SSE-KMS, or SSE-C)",
					},
					TerraformCode: `
resource "aws_s3_bucket_server_side_encryption_configuration" "encryption" {
  bucket = "` + bucket.Name + `"

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}`,
					RiskLevel: "low",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.1.1", Version: "1.4.0"},
					{Framework: "PCI-DSS", Control: "3.4", Version: "3.2.1"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}

		// Check for publicly readable buckets
		if bucket.PublicRead {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-s3-public-read-%s", bucket.Name),
				RuleID:         "AWS-S3-002",
				Title:          "S3 Bucket Publicly Readable",
				Description:    "S3 bucket allows public read access, potentially exposing sensitive data",
				Severity:       "critical",
				Category:       "access",
				ResourceType:   "aws.s3.bucket",
				ResourceID:     bucket.Name,
				ResourceName:   bucket.Name,
				ResourceRegion: bucket.Region,
				Provider:       "aws",
				Service:        "s3",
				Status:         "open",
				Evidence: map[string]interface{}{
					"bucket_name":  bucket.Name,
					"public_read":  bucket.PublicRead,
					"public_write": bucket.PublicWrite,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Review bucket contents and access requirements",
						"Enable S3 Block Public Access settings",
						"Remove public read permissions if not required",
					},
					RiskLevel: "high",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.1.5", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}

		// Check for versioning
		if bucket.Versioning != "Enabled" {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-s3-versioning-%s", bucket.Name),
				RuleID:         "AWS-S3-003",
				Title:          "S3 Bucket Versioning Disabled",
				Description:    "S3 bucket does not have versioning enabled, which could lead to data loss",
				Severity:       "medium",
				Category:       "backup",
				ResourceType:   "aws.s3.bucket",
				ResourceID:     bucket.Name,
				ResourceName:   bucket.Name,
				ResourceRegion: bucket.Region,
				Provider:       "aws",
				Service:        "s3",
				Status:         "open",
				Evidence: map[string]interface{}{
					"bucket_name": bucket.Name,
					"versioning":  bucket.Versioning,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Enable versioning on S3 bucket",
						"Consider lifecycle policies to manage old versions",
					},
					RiskLevel: "low",
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}
	}

	return findings
}

func (a *MultiCloudAssessor) checkAWSIAMSecurity(users []models.IAMUser, roles []models.IAMRole) []models.Finding {
	var findings []models.Finding

	// Check IAM users
	for _, user := range users {
		// Check for users with multiple access keys
		if len(user.AccessKeys) > 1 {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-iam-multiple-keys-%s", user.UserName),
				RuleID:         "AWS-IAM-001",
				Title:          "IAM User Has Multiple Access Keys",
				Description:    "IAM user has multiple active access keys, increasing security risk",
				Severity:       "medium",
				Category:       "access",
				ResourceType:   "aws.iam.user",
				ResourceID:     user.ARN,
				ResourceName:   user.UserName,
				Provider:       "aws",
				Service:        "iam",
				Status:         "open",
				Evidence: map[string]interface{}{
					"user_name":    user.UserName,
					"access_keys":  len(user.AccessKeys),
					"key_details":  user.AccessKeys,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "manual",
					Steps: []string{
						"Review necessity of multiple access keys",
						"Deactivate and delete unused access keys",
						"Rotate active access keys regularly",
					},
					RiskLevel: "medium",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "1.4", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}

		// Check for old access keys
		for _, key := range user.AccessKeys {
			if time.Since(key.CreateDate) > 90*24*time.Hour {
				finding := models.Finding{
					ID:             fmt.Sprintf("aws-iam-old-key-%s-%s", user.UserName, key.AccessKeyID),
					RuleID:         "AWS-IAM-002",
					Title:          "IAM Access Key Older Than 90 Days",
					Description:    "IAM user has an access key older than 90 days, should be rotated regularly",
					Severity:       "medium",
					Category:       "access",
					ResourceType:   "aws.iam.access-key",
					ResourceID:     key.AccessKeyID,
					ResourceName:   fmt.Sprintf("%s-%s", user.UserName, key.AccessKeyID),
					Provider:       "aws",
					Service:        "iam",
					Status:         "open",
					Evidence: map[string]interface{}{
						"user_name":     user.UserName,
						"access_key_id": key.AccessKeyID,
						"age_days":      int(time.Since(key.CreateDate).Hours() / 24),
						"create_date":   key.CreateDate,
					},
					Remediation: models.RemediationInfo{
						Available:       true,
						AutomationLevel: "manual",
						Steps: []string{
							"Create new access key",
							"Update applications to use new key",
							"Test applications with new key",
							"Delete old access key",
						},
						RiskLevel: "medium",
					},
					Compliance: []models.ComplianceTag{
						{Framework: "CIS", Control: "1.4", Version: "1.4.0"},
					},
					FirstDetected: time.Now(),
					LastSeen:      time.Now(),
				}
				findings = append(findings, finding)
			}
		}
	}

	return findings
}

func (a *MultiCloudAssessor) checkAWSNetworkSecurity(securityGroups []models.SecurityGroup) []models.Finding {
	var findings []models.Finding

	for _, sg := range securityGroups {
		// Check for overly permissive inbound rules
		for _, rule := range sg.InboundRules {
			for _, source := range rule.Source {
				if source == "0.0.0.0/0" && (rule.Protocol == "tcp" || rule.Protocol == "-1") {
					severity := "high"
					if rule.FromPort == 22 || rule.FromPort == 3389 {
						severity = "critical"
					}

					finding := models.Finding{
						ID:             fmt.Sprintf("aws-sg-open-%s-%d", sg.GroupID, rule.FromPort),
						RuleID:         "AWS-SG-001",
						Title:          "Security Group Allows Unrestricted Inbound Access",
						Description:    fmt.Sprintf("Security group allows unrestricted inbound access on port %d", rule.FromPort),
						Severity:       severity,
						Category:       "network",
						ResourceType:   "aws.ec2.security-group",
						ResourceID:     sg.GroupID,
						ResourceName:   sg.GroupName,
						ResourceRegion: sg.Region,
						Provider:       "aws",
						Service:        "ec2",
						Status:         "open",
						Evidence: map[string]interface{}{
							"group_id":    sg.GroupID,
							"group_name":  sg.GroupName,
							"protocol":    rule.Protocol,
							"from_port":   rule.FromPort,
							"to_port":     rule.ToPort,
							"source_cidr": source,
						},
						Remediation: models.RemediationInfo{
							Available:       true,
							AutomationLevel: "semi-automated",
							Steps: []string{
								"Review necessity of unrestricted access",
								"Restrict source IP ranges to specific networks",
								"Consider using AWS Systems Manager Session Manager for SSH access",
							},
							RiskLevel: "high",
						},
						Compliance: []models.ComplianceTag{
							{Framework: "CIS", Control: "4.1", Version: "1.4.0"},
						},
						FirstDetected: time.Now(),
						LastSeen:      time.Now(),
					}
					findings = append(findings, finding)
				}
			}
		}
	}

	return findings
}

func (a *MultiCloudAssessor) checkAWSRDSSecurity(instances []models.RDSInstance) []models.Finding {
	var findings []models.Finding

	for _, instance := range instances {
		// Check for unencrypted RDS instances
		if !instance.StorageEncrypted {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-rds-encryption-%s", instance.DBInstanceIdentifier),
				RuleID:         "AWS-RDS-001",
				Title:          "RDS Instance Not Encrypted",
				Description:    "RDS instance does not have encryption enabled for data at rest",
				Severity:       "high",
				Category:       "encryption",
				ResourceType:   "aws.rds.instance",
				ResourceID:     instance.DBInstanceIdentifier,
				ResourceName:   instance.DBInstanceIdentifier,
				ResourceRegion: instance.Region,
				Provider:       "aws",
				Service:        "rds",
				Status:         "open",
				Evidence: map[string]interface{}{
					"db_instance_id":    instance.DBInstanceIdentifier,
					"engine":            instance.Engine,
					"storage_encrypted": instance.StorageEncrypted,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "manual",
					Steps: []string{
						"Create encrypted snapshot of existing database",
						"Create new encrypted RDS instance from snapshot",
						"Update application connection strings",
						"Delete old unencrypted instance",
					},
					RiskLevel: "high",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.3.1", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}

		// Check for publicly accessible RDS instances
		if instance.PubliclyAccessible {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-rds-public-%s", instance.DBInstanceIdentifier),
				RuleID:         "AWS-RDS-002",
				Title:          "RDS Instance Publicly Accessible",
				Description:    "RDS instance is configured to be publicly accessible from the internet",
				Severity:       "critical",
				Category:       "network",
				ResourceType:   "aws.rds.instance",
				ResourceID:     instance.DBInstanceIdentifier,
				ResourceName:   instance.DBInstanceIdentifier,
				ResourceRegion: instance.Region,
				Provider:       "aws",
				Service:        "rds",
				Status:         "open",
				Evidence: map[string]interface{}{
					"db_instance_id":      instance.DBInstanceIdentifier,
					"publicly_accessible": instance.PubliclyAccessible,
					"multi_az":            instance.MultiAZ,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Modify RDS instance to disable public accessibility",
						"Ensure RDS is in private subnet",
						"Use VPN or bastion host for administrative access",
					},
					RiskLevel: "high",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.3.3", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}
	}

	return findings
}

func (a *MultiCloudAssessor) checkAWSCloudTrailSecurity(trails []models.CloudTrail) []models.Finding {
	var findings []models.Finding

	if len(trails) == 0 {
		finding := models.Finding{
			ID:          fmt.Sprintf("aws-cloudtrail-missing-%d", time.Now().Unix()),
			RuleID:      "AWS-CLOUDTRAIL-001",
			Title:       "No CloudTrail Configured",
			Description: "No CloudTrail is configured for this AWS account, logging is not enabled",
			Severity:    "critical",
			Category:    "logging",
			ResourceType: "aws.cloudtrail",
			ResourceID:   "N/A",
			ResourceName: "CloudTrail",
			Provider:     "aws",
			Service:      "cloudtrail",
			Status:       "open",
			Evidence: map[string]interface{}{
				"trails_count": len(trails),
			},
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "automated",
				Steps: []string{
					"Create CloudTrail trail",
					"Configure S3 bucket for log storage",
					"Enable log file integrity validation",
					"Consider enabling CloudWatch Logs integration",
				},
				RiskLevel: "high",
			},
			Compliance: []models.ComplianceTag{
				{Framework: "CIS", Control: "2.1", Version: "1.4.0"},
			},
			FirstDetected: time.Now(),
			LastSeen:      time.Now(),
		}
		findings = append(findings, finding)
	}

	for _, trail := range trails {
		// Check if CloudTrail is logging
		if !trail.IsLogging {
			finding := models.Finding{
				ID:             fmt.Sprintf("aws-cloudtrail-disabled-%s", trail.Name),
				RuleID:         "AWS-CLOUDTRAIL-002",
				Title:          "CloudTrail Logging Disabled",
				Description:    "CloudTrail exists but logging is disabled",
				Severity:       "high",
				Category:       "logging",
				ResourceType:   "aws.cloudtrail",
				ResourceID:     trail.Name,
				ResourceName:   trail.Name,
				Provider:       "aws",
				Service:        "cloudtrail",
				Status:         "open",
				Evidence: map[string]interface{}{
					"trail_name":  trail.Name,
					"is_logging":  trail.IsLogging,
					"s3_bucket":   trail.S3BucketName,
				},
				Remediation: models.RemediationInfo{
					Available:       true,
					AutomationLevel: "automated",
					Steps: []string{
						"Enable CloudTrail logging",
						"Verify S3 bucket permissions",
					},
					RiskLevel: "low",
				},
				Compliance: []models.ComplianceTag{
					{Framework: "CIS", Control: "2.1", Version: "1.4.0"},
				},
				FirstDetected: time.Now(),
				LastSeen:      time.Now(),
			}
			findings = append(findings, finding)
		}
	}

	return findings
}

func (a *MultiCloudAssessor) updateSummary(result *models.AssessmentResult) {
	summary := &result.Summary
	
	for _, finding := range result.Findings {
		summary.TotalFindings++
		summary.BySeverity[finding.Severity]++
		summary.ByCategory[finding.Category]++
		summary.ByProvider[finding.Provider]++
		summary.ByService[finding.Service]++
	}

	// Calculate compliance score (simplified)
	if summary.TotalFindings > 0 {
		criticalAndHigh := summary.BySeverity["critical"] + summary.BySeverity["high"]
		summary.ComplianceScore = float64(summary.TotalFindings-criticalAndHigh) / float64(summary.TotalFindings) * 100
	} else {
		summary.ComplianceScore = 100.0
	}
}

func (s *QuickScanner) QuickScan(ctx context.Context, providers []string, services []string) ([]models.Finding, error) {
	s.logger.Info("Starting quick security scan")
	
	var allFindings []models.Finding
	
	for _, provider := range providers {
		findings, err := s.assessor.assessProvider(ctx, provider)
		if err != nil {
			s.logger.Errorf("Failed to scan provider %s: %v", provider, err)
			continue
		}
		
		// Filter by services if specified
		if len(services) > 0 {
			var filteredFindings []models.Finding
			for _, finding := range findings {
				for _, service := range services {
					if finding.Service == service {
						filteredFindings = append(filteredFindings, finding)
						break
					}
				}
			}
			findings = filteredFindings
		}
		
		allFindings = append(allFindings, findings...)
	}
	
	s.logger.Infof("Quick scan completed. Found %d findings", len(allFindings))
	return allFindings, nil
}

func loadSecurityRules() []models.SecurityRule {
	// This would typically load from a configuration file or database
	// For now, return empty slice as rules are implemented in the assessment functions
	return []models.SecurityRule{}
}