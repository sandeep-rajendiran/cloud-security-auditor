package remediation

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
)

type Remediator struct {
	config *config.Config
	logger *logrus.Logger
}

type RemediationResult struct {
	PlanID           string `json:"plan_id"`
	RemediatedCount  int    `json:"remediated_count"`
	FailedCount      int    `json:"failed_count"`
	SkippedCount     int    `json:"skipped_count"`
	ExecutionTime    time.Duration `json:"execution_time"`
	Actions          []models.RemediationAction `json:"actions"`
	RollbackPlan     *models.RollbackPlan `json:"rollback_plan,omitempty"`
}

func NewRemediator(cfg *config.Config) *Remediator {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	return &Remediator{
		config: cfg,
		logger: logger,
	}
}

func (r *Remediator) ApplyRemediations(ctx context.Context, assessmentFile string, dryRun bool, severityLevels []string) (*RemediationResult, error) {
	r.logger.Infof("Starting remediation process (dry-run: %v)", dryRun)

	// Load assessment results
	findings, err := r.loadFindings(assessmentFile)
	if err != nil {
		return nil, fmt.Errorf("failed to load findings: %w", err)
	}

	// Filter findings by severity
	filteredFindings := r.filterBySeverity(findings, severityLevels)
	r.logger.Infof("Processing %d findings for remediation", len(filteredFindings))

	// Create remediation plan
	plan := r.createRemediationPlan(filteredFindings, dryRun)
	
	// Execute remediation plan
	result, err := r.executePlan(ctx, plan)
	if err != nil {
		return nil, fmt.Errorf("failed to execute remediation plan: %w", err)
	}

	r.logger.Infof("Remediation completed: %d successful, %d failed, %d skipped", 
		result.RemediatedCount, result.FailedCount, result.SkippedCount)

	return result, nil
}

func (r *Remediator) loadFindings(assessmentFile string) ([]models.Finding, error) {
	// This would typically load from the assessment file
	// For now, return demo findings
	return []models.Finding{
		{
			ID:           "demo-finding-1",
			RuleID:       "AWS-S3-001",
			Title:        "S3 Bucket Not Encrypted",
			Severity:     "high",
			Category:     "encryption",
			ResourceType: "aws.s3.bucket",
			ResourceID:   "demo-bucket-1",
			Provider:     "aws",
			Service:      "s3",
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "automated",
				TerraformCode: `
resource "aws_s3_bucket_server_side_encryption_configuration" "encryption" {
  bucket = "demo-bucket-1"
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}`,
				RiskLevel: "low",
			},
		},
		{
			ID:           "demo-finding-2",
			RuleID:       "AWS-EC2-002",
			Title:        "EC2 Instance Has Public IP",
			Severity:     "high",
			Category:     "network",
			ResourceType: "aws.ec2.instance",
			ResourceID:   "i-1234567890abcdef0",
			Provider:     "aws",
			Service:      "ec2",
			Remediation: models.RemediationInfo{
				Available:       true,
				AutomationLevel: "semi-automated",
				AnsiblePlaybook: "aws-ec2-network-security.yml",
				RiskLevel:       "medium",
			},
		},
	}, nil
}

func (r *Remediator) filterBySeverity(findings []models.Finding, severityLevels []string) []models.Finding {
	if len(severityLevels) == 0 {
		return findings
	}

	severityMap := make(map[string]bool)
	for _, level := range severityLevels {
		severityMap[level] = true
	}

	var filtered []models.Finding
	for _, finding := range findings {
		if severityMap[finding.Severity] {
			filtered = append(filtered, finding)
		}
	}

	return filtered
}

func (r *Remediator) createRemediationPlan(findings []models.Finding, dryRun bool) *models.RemediationPlan {
	plan := &models.RemediationPlan{
		ID:          fmt.Sprintf("plan-%d", time.Now().Unix()),
		Name:        "Automated Security Remediation",
		Description: fmt.Sprintf("Remediation plan for %d security findings", len(findings)),
		CreatedAt:   time.Now(),
		DryRun:      dryRun,
		Actions:     []models.RemediationAction{},
		Status:      "created",
	}

	// Create remediation actions for each finding
	order := 1
	for _, finding := range findings {
		if !finding.Remediation.Available {
			continue
		}

		action := models.RemediationAction{
			ID:          fmt.Sprintf("action-%s-%d", finding.ID, time.Now().Unix()),
			Description: fmt.Sprintf("Remediate: %s", finding.Title),
			ResourceID:  finding.ResourceID,
			Provider:    finding.Provider,
			Service:     finding.Service,
			Order:       order,
			Status:      "pending",
		}

		// Determine remediation type and script
		switch finding.Remediation.AutomationLevel {
		case "automated":
			if finding.Remediation.TerraformCode != "" {
				action.Type = "terraform"
				action.Script = finding.Remediation.TerraformCode
			} else {
				action.Type = "aws-cli"
				action.Script = r.generateAWSCLIScript(finding)
			}
		case "semi-automated":
			if finding.Remediation.AnsiblePlaybook != "" {
				action.Type = "ansible"
				action.Script = finding.Remediation.AnsiblePlaybook
			} else {
				action.Type = "manual"
				action.Script = "Manual remediation required"
			}
		default:
			action.Type = "manual"
			action.Script = "Manual remediation required"
		}

		plan.Actions = append(plan.Actions, action)
		plan.Findings = append(plan.Findings, finding.ID)
		order++
	}

	// Create rollback plan
	plan.RollbackPlan = r.createRollbackPlan(plan)

	return plan
}

func (r *Remediator) executePlan(ctx context.Context, plan *models.RemediationPlan) (*RemediationResult, error) {
	startTime := time.Now()
	result := &RemediationResult{
		PlanID:       plan.ID,
		Actions:      []models.RemediationAction{},
		RollbackPlan: plan.RollbackPlan,
	}

	plan.Status = "executing"
	plan.ExecutedAt = time.Now()

	for i, action := range plan.Actions {
		r.logger.Infof("Executing action %d/%d: %s", i+1, len(plan.Actions), action.Description)
		
		actionStartTime := time.Now()
		action.Status = "running"

		err := r.executeAction(ctx, &action, plan.DryRun)
		action.Duration = time.Since(actionStartTime)

		if err != nil {
			action.Status = "failed"
			action.Error = err.Error()
			result.FailedCount++
			r.logger.Errorf("Action failed: %s - %v", action.Description, err)
		} else {
			action.Status = "completed"
			result.RemediatedCount++
			r.logger.Infof("Action completed: %s", action.Description)
		}

		result.Actions = append(result.Actions, action)

		// Stop on critical errors unless it's a dry run
		if err != nil && !plan.DryRun && r.isCriticalError(err) {
			r.logger.Error("Critical error encountered, stopping remediation")
			break
		}
	}

	result.ExecutionTime = time.Since(startTime)
	plan.Status = "completed"
	plan.CompletedAt = time.Now()

	return result, nil
}

func (r *Remediator) executeAction(ctx context.Context, action *models.RemediationAction, dryRun bool) error {
	if dryRun {
		r.logger.Infof("DRY RUN: Would execute %s action: %s", action.Type, action.Description)
		action.Output = "Dry run - no changes made"
		return nil
	}

	switch action.Type {
	case "terraform":
		return r.executeTerraform(ctx, action)
	case "ansible":
		return r.executeAnsible(ctx, action)
	case "aws-cli":
		return r.executeAWSCLI(ctx, action)
	case "manual":
		r.logger.Warnf("Manual action requires human intervention: %s", action.Description)
		action.Output = "Manual action - requires human intervention"
		return nil
	default:
		return fmt.Errorf("unsupported action type: %s", action.Type)
	}
}

func (r *Remediator) executeTerraform(ctx context.Context, action *models.RemediationAction) error {
	// Create temporary directory for Terraform files
	tempDir, err := os.MkdirTemp("", "remediation-terraform-")
	if err != nil {
		return fmt.Errorf("failed to create temp directory: %w", err)
	}
	defer os.RemoveAll(tempDir)

	// Write Terraform configuration
	tfFile := filepath.Join(tempDir, "main.tf")
	if err := os.WriteFile(tfFile, []byte(action.Script), 0644); err != nil {
		return fmt.Errorf("failed to write Terraform file: %w", err)
	}

	// Initialize Terraform
	initCmd := exec.CommandContext(ctx, r.config.Remediation.TerraformBinary, "init")
	initCmd.Dir = tempDir
	if output, err := initCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("terraform init failed: %w, output: %s", err, output)
	}

	// Plan Terraform changes
	planCmd := exec.CommandContext(ctx, r.config.Remediation.TerraformBinary, "plan", "-out=tfplan")
	planCmd.Dir = tempDir
	planOutput, err := planCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("terraform plan failed: %w, output: %s", err, planOutput)
	}

	// Apply Terraform changes
	applyCmd := exec.CommandContext(ctx, r.config.Remediation.TerraformBinary, "apply", "-auto-approve", "tfplan")
	applyCmd.Dir = tempDir
	applyOutput, err := applyCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("terraform apply failed: %w, output: %s", err, applyOutput)
	}

	action.Output = fmt.Sprintf("Terraform executed successfully:\n%s", applyOutput)
	return nil
}

func (r *Remediator) executeAnsible(ctx context.Context, action *models.RemediationAction) error {
	playbookPath := action.Script
	
	// If script is not a file path, assume it's a playbook name in our ansible directory
	if !strings.HasPrefix(playbookPath, "/") && !strings.HasPrefix(playbookPath, "./") {
		playbookPath = filepath.Join("ansible/playbooks", playbookPath)
	}

	// Check if playbook exists
	if _, err := os.Stat(playbookPath); os.IsNotExist(err) {
		return fmt.Errorf("ansible playbook not found: %s", playbookPath)
	}

	// Execute Ansible playbook
	cmd := exec.CommandContext(ctx, r.config.Remediation.AnsibleBinary, playbookPath, "--check")
	if action.Parameters != nil {
		for key, value := range action.Parameters {
			cmd.Args = append(cmd.Args, "-e", fmt.Sprintf("%s=%s", key, value))
		}
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ansible playbook failed: %w, output: %s", err, output)
	}

	action.Output = fmt.Sprintf("Ansible playbook executed successfully:\n%s", output)
	return nil
}

func (r *Remediator) executeAWSCLI(ctx context.Context, action *models.RemediationAction) error {
	// Parse and execute AWS CLI commands
	commands := strings.Split(action.Script, "\n")
	var outputs []string

	for _, command := range commands {
		command = strings.TrimSpace(command)
		if command == "" || strings.HasPrefix(command, "#") {
			continue
		}

		// Split command into parts
		parts := strings.Fields(command)
		if len(parts) == 0 {
			continue
		}

		cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("command failed: %s, error: %w, output: %s", command, err, output)
		}

		outputs = append(outputs, fmt.Sprintf("Command: %s\nOutput: %s", command, output))
	}

	action.Output = strings.Join(outputs, "\n---\n")
	return nil
}

func (r *Remediator) generateAWSCLIScript(finding models.Finding) string {
	switch finding.RuleID {
	case "AWS-S3-001": // S3 encryption
		return fmt.Sprintf(`aws s3api put-bucket-encryption --bucket %s --server-side-encryption-configuration '{
  "Rules": [
    {
      "ApplyServerSideEncryptionByDefault": {
        "SSEAlgorithm": "AES256"
      }
    }
  ]
}'`, finding.ResourceID)

	case "AWS-S3-003": // S3 versioning
		return fmt.Sprintf(`aws s3api put-bucket-versioning --bucket %s --versioning-configuration Status=Enabled`, finding.ResourceID)

	case "AWS-EC2-001": // EC2 tags
		return fmt.Sprintf(`aws ec2 create-tags --resources %s --tags Key=Project,Value=cloud-security-auditor Key=ManagedBy,Value=automated`, finding.ResourceID)

	default:
		return "# Manual remediation required - no automated script available"
	}
}

func (r *Remediator) createRollbackPlan(plan *models.RemediationPlan) *models.RollbackPlan {
	rollback := &models.RollbackPlan{
		ID:          fmt.Sprintf("rollback-%s", plan.ID),
		Description: fmt.Sprintf("Rollback plan for %s", plan.Name),
		CreatedAt:   time.Now(),
		Actions:     []models.RemediationAction{},
	}

	// Create rollback actions (simplified)
	for i := len(plan.Actions) - 1; i >= 0; i-- {
		action := plan.Actions[i]
		rollbackAction := models.RemediationAction{
			ID:          fmt.Sprintf("rollback-%s", action.ID),
			Type:        action.Type,
			Description: fmt.Sprintf("Rollback: %s", action.Description),
			ResourceID:  action.ResourceID,
			Provider:    action.Provider,
			Service:     action.Service,
			Order:       len(plan.Actions) - i,
			Status:      "pending",
			Script:      r.generateRollbackScript(action),
		}
		rollback.Actions = append(rollback.Actions, rollbackAction)
	}

	return rollback
}

func (r *Remediator) generateRollbackScript(action models.RemediationAction) string {
	switch action.Type {
	case "terraform":
		return "terraform destroy -auto-approve"
	case "aws-cli":
		// Generate reverse AWS CLI commands (simplified)
		return "# Rollback script would reverse the changes made"
	default:
		return "# Manual rollback required"
	}
}

func (r *Remediator) isCriticalError(err error) bool {
	criticalErrors := []string{
		"access denied",
		"insufficient permissions",
		"resource not found",
		"invalid credentials",
	}

	errorStr := strings.ToLower(err.Error())
	for _, critical := range criticalErrors {
		if strings.Contains(errorStr, critical) {
			return true
		}
	}

	return false
}