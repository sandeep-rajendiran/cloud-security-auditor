package models

import (
	"time"
)

// Common types for all cloud providers

type AssessmentResult struct {
	ID               string             `json:"id"`
	Timestamp        time.Time          `json:"timestamp"`
	Provider         string             `json:"provider"`
	Region           string             `json:"region,omitempty"`
	AccountID        string             `json:"account_id,omitempty"`
	SubscriptionID   string             `json:"subscription_id,omitempty"`
	ProjectID        string             `json:"project_id,omitempty"`
	Findings         []Finding          `json:"findings"`
	Summary          AssessmentSummary  `json:"summary"`
	Metadata         map[string]string  `json:"metadata"`
	Duration         time.Duration      `json:"duration"`
	Status           string             `json:"status"`
}

type Finding struct {
	ID              string            `json:"id"`
	RuleID          string            `json:"rule_id"`
	Title           string            `json:"title"`
	Description     string            `json:"description"`
	Severity        string            `json:"severity"` // critical, high, medium, low, info
	Category        string            `json:"category"`
	ResourceType    string            `json:"resource_type"`
	ResourceID      string            `json:"resource_id"`
	ResourceName    string            `json:"resource_name"`
	ResourceRegion  string            `json:"resource_region"`
	Provider        string            `json:"provider"`
	Service         string            `json:"service"`
	Status          string            `json:"status"` // open, resolved, suppressed
	Evidence        map[string]interface{} `json:"evidence"`
	Remediation     RemediationInfo   `json:"remediation"`
	Compliance      []ComplianceTag   `json:"compliance"`
	Tags            map[string]string `json:"tags"`
	FirstDetected   time.Time         `json:"first_detected"`
	LastSeen        time.Time         `json:"last_seen"`
}

type AssessmentSummary struct {
	TotalFindings   int               `json:"total_findings"`
	BySeverity      map[string]int    `json:"by_severity"`
	ByCategory      map[string]int    `json:"by_category"`
	ByProvider      map[string]int    `json:"by_provider"`
	ByService       map[string]int    `json:"by_service"`
	ResourcesScanned int              `json:"resources_scanned"`
	ComplianceScore  float64          `json:"compliance_score"`
}

type RemediationInfo struct {
	Available       bool              `json:"available"`
	AutomationLevel string            `json:"automation_level"` // manual, semi-automated, automated
	Steps           []string          `json:"steps"`
	TerraformCode   string            `json:"terraform_code,omitempty"`
	AnsiblePlaybook string            `json:"ansible_playbook,omitempty"`
	EstimatedTime   time.Duration     `json:"estimated_time"`
	RiskLevel       string            `json:"risk_level"` // low, medium, high
}

type ComplianceTag struct {
	Framework   string `json:"framework"` // CIS, NIST, ISO27001, SOC2, PCI-DSS
	Control     string `json:"control"`
	Version     string `json:"version"`
	Description string `json:"description"`
}

// AWS-specific models

type EC2Instance struct {
	InstanceID       string            `json:"instance_id"`
	InstanceType     string            `json:"instance_type"`
	State            string            `json:"state"`
	Region           string            `json:"region"`
	AvailabilityZone string            `json:"availability_zone"`
	VpcID            string            `json:"vpc_id"`
	SubnetID         string            `json:"subnet_id"`
	SecurityGroups   []string          `json:"security_groups"`
	PublicIP         string            `json:"public_ip"`
	PrivateIP        string            `json:"private_ip"`
	LaunchTime       time.Time         `json:"launch_time"`
	Tags             map[string]string `json:"tags"`
}

type S3Bucket struct {
	Name         string            `json:"name"`
	Region       string            `json:"region"`
	CreationDate time.Time         `json:"creation_date"`
	Encrypted    bool              `json:"encrypted"`
	Versioning   string            `json:"versioning"`
	PublicRead   bool              `json:"public_read"`
	PublicWrite  bool              `json:"public_write"`
	Tags         map[string]string `json:"tags"`
}

type IAMUser struct {
	UserName     string      `json:"user_name"`
	UserID       string      `json:"user_id"`
	ARN          string      `json:"arn"`
	CreateDate   time.Time   `json:"create_date"`
	Policies     []string    `json:"policies"`
	Groups       []string    `json:"groups"`
	AccessKeys   []AccessKey `json:"access_keys"`
	MFAEnabled   bool        `json:"mfa_enabled"`
	LastActivity time.Time   `json:"last_activity"`
}

type IAMRole struct {
	RoleName     string            `json:"role_name"`
	RoleID       string            `json:"role_id"`
	ARN          string            `json:"arn"`
	CreateDate   time.Time         `json:"create_date"`
	Policies     []string          `json:"policies"`
	TrustPolicy  string            `json:"trust_policy"`
	Tags         map[string]string `json:"tags"`
}

type AccessKey struct {
	AccessKeyID string    `json:"access_key_id"`
	Status      string    `json:"status"`
	CreateDate  time.Time `json:"create_date"`
	LastUsed    time.Time `json:"last_used"`
}

type SecurityGroup struct {
	GroupID       string         `json:"group_id"`
	GroupName     string         `json:"group_name"`
	Description   string         `json:"description"`
	VpcID         string         `json:"vpc_id"`
	Region        string         `json:"region"`
	InboundRules  []SecurityRule `json:"inbound_rules"`
	OutboundRules []SecurityRule `json:"outbound_rules"`
}

type SecurityRule struct {
	Protocol string   `json:"protocol"`
	FromPort int32    `json:"from_port"`
	ToPort   int32    `json:"to_port"`
	Source   []string `json:"source"`
}

type VPC struct {
	VpcID      string            `json:"vpc_id"`
	CidrBlock  string            `json:"cidr_block"`
	State      string            `json:"state"`
	Region     string            `json:"region"`
	IsDefault  bool              `json:"is_default"`
	Tags       map[string]string `json:"tags"`
}

type RDSInstance struct {
	DBInstanceIdentifier string    `json:"db_instance_identifier"`
	DBInstanceClass      string    `json:"db_instance_class"`
	Engine               string    `json:"engine"`
	EngineVersion        string    `json:"engine_version"`
	DBInstanceStatus     string    `json:"db_instance_status"`
	Region               string    `json:"region"`
	MultiAZ              bool      `json:"multi_az"`
	PubliclyAccessible   bool      `json:"publicly_accessible"`
	StorageEncrypted     bool      `json:"storage_encrypted"`
	InstanceCreateTime   time.Time `json:"instance_create_time"`
}

type CloudTrail struct {
	Name                string `json:"name"`
	S3BucketName        string `json:"s3_bucket_name"`
	S3KeyPrefix         string `json:"s3_key_prefix"`
	IncludeGlobalEvents bool   `json:"include_global_events"`
	IsMultiRegionTrail  bool   `json:"is_multi_region_trail"`
	IsLogging           bool   `json:"is_logging"`
}

// Azure-specific models

type AzureVirtualMachine struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Location         string            `json:"location"`
	ResourceGroup    string            `json:"resource_group"`
	Size             string            `json:"size"`
	OSType           string            `json:"os_type"`
	PowerState       string            `json:"power_state"`
	NetworkInterfaces []string         `json:"network_interfaces"`
	Tags             map[string]string `json:"tags"`
	CreationTime     time.Time         `json:"creation_time"`
}

type AzureStorageAccount struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Location          string            `json:"location"`
	ResourceGroup     string            `json:"resource_group"`
	Kind              string            `json:"kind"`
	SKU               string            `json:"sku"`
	EncryptionEnabled bool              `json:"encryption_enabled"`
	PublicAccess      bool              `json:"public_access"`
	Tags              map[string]string `json:"tags"`
	CreationTime      time.Time         `json:"creation_time"`
}

type AzureKeyVault struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Location      string            `json:"location"`
	ResourceGroup string            `json:"resource_group"`
	SKU           string            `json:"sku"`
	SoftDelete    bool              `json:"soft_delete"`
	PurgeProtection bool            `json:"purge_protection"`
	NetworkACLs   string            `json:"network_acls"`
	Tags          map[string]string `json:"tags"`
	CreationTime  time.Time         `json:"creation_time"`
}

type AzureNetworkSecurityGroup struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	Location      string              `json:"location"`
	ResourceGroup string              `json:"resource_group"`
	SecurityRules []AzureSecurityRule `json:"security_rules"`
	Tags          map[string]string   `json:"tags"`
}

type AzureSecurityRule struct {
	Name                     string   `json:"name"`
	Protocol                 string   `json:"protocol"`
	Direction                string   `json:"direction"`
	Access                   string   `json:"access"`
	Priority                 int      `json:"priority"`
	SourceAddressPrefix      string   `json:"source_address_prefix"`
	DestinationAddressPrefix string   `json:"destination_address_prefix"`
	SourcePortRange          string   `json:"source_port_range"`
	DestinationPortRange     string   `json:"destination_port_range"`
}

// GCP-specific models

type GCPComputeInstance struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Zone          string            `json:"zone"`
	Project       string            `json:"project"`
	MachineType   string            `json:"machine_type"`
	Status        string            `json:"status"`
	PublicIP      string            `json:"public_ip"`
	PrivateIP     string            `json:"private_ip"`
	ServiceAccount string           `json:"service_account"`
	Labels        map[string]string `json:"labels"`
	CreationTime  time.Time         `json:"creation_time"`
}

type GCPStorageBucket struct {
	Name          string            `json:"name"`
	Location      string            `json:"location"`
	StorageClass  string            `json:"storage_class"`
	Versioning    bool              `json:"versioning"`
	Encryption    bool              `json:"encryption"`
	PublicAccess  bool              `json:"public_access"`
	Labels        map[string]string `json:"labels"`
	CreationTime  time.Time         `json:"creation_time"`
}

type GCPCloudSQLInstance struct {
	Name            string            `json:"name"`
	Project         string            `json:"project"`
	Region          string            `json:"region"`
	DatabaseVersion string            `json:"database_version"`
	Tier            string            `json:"tier"`
	State           string            `json:"state"`
	BackupEnabled   bool              `json:"backup_enabled"`
	SSLRequired     bool              `json:"ssl_required"`
	PublicIP        bool              `json:"public_ip"`
	Labels          map[string]string `json:"labels"`
	CreationTime    time.Time         `json:"creation_time"`
}

type GCPIAMPolicy struct {
	Resource string         `json:"resource"`
	Bindings []IAMBinding   `json:"bindings"`
	Etag     string         `json:"etag"`
	Version  int            `json:"version"`
}

type IAMBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

// Remediation models

type RemediationPlan struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Description  string              `json:"description"`
	Findings     []string            `json:"findings"`
	Actions      []RemediationAction `json:"actions"`
	Status       string              `json:"status"`
	CreatedAt    time.Time           `json:"created_at"`
	ExecutedAt   time.Time           `json:"executed_at,omitempty"`
	CompletedAt  time.Time           `json:"completed_at,omitempty"`
	ExecutedBy   string              `json:"executed_by"`
	DryRun       bool                `json:"dry_run"`
	RollbackPlan *RollbackPlan       `json:"rollback_plan,omitempty"`
}

type RemediationAction struct {
	ID          string            `json:"id"`
	Type        string            `json:"type"` // terraform, ansible, aws-cli, azure-cli, gcloud
	Description string            `json:"description"`
	ResourceID  string            `json:"resource_id"`
	Provider    string            `json:"provider"`
	Service     string            `json:"service"`
	Script      string            `json:"script"`
	Parameters  map[string]string `json:"parameters"`
	Order       int               `json:"order"`
	Status      string            `json:"status"`
	Output      string            `json:"output,omitempty"`
	Error       string            `json:"error,omitempty"`
	Duration    time.Duration     `json:"duration"`
}

type RollbackPlan struct {
	ID          string              `json:"id"`
	Actions     []RemediationAction `json:"actions"`
	Description string              `json:"description"`
	CreatedAt   time.Time           `json:"created_at"`
}

// Reporting models

type SecurityReport struct {
	ID              string              `json:"id"`
	Title           string              `json:"title"`
	Description     string              `json:"description"`
	GeneratedAt     time.Time           `json:"generated_at"`
	GeneratedBy     string              `json:"generated_by"`
	ReportType      string              `json:"report_type"` // executive, technical, compliance
	TimeRange       TimeRange           `json:"time_range"`
	Scope           ReportScope         `json:"scope"`
	Summary         ReportSummary       `json:"summary"`
	Sections        []ReportSection     `json:"sections"`
	Recommendations []Recommendation    `json:"recommendations"`
	Appendices      []ReportAppendix    `json:"appendices"`
}

type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type ReportScope struct {
	Providers      []string `json:"providers"`
	Regions        []string `json:"regions"`
	Services       []string `json:"services"`
	SeverityLevels []string `json:"severity_levels"`
	Frameworks     []string `json:"frameworks"`
}

type ReportSummary struct {
	TotalResources     int                 `json:"total_resources"`
	TotalFindings      int                 `json:"total_findings"`
	SecurityScore      float64             `json:"security_score"`
	ComplianceScores   map[string]float64  `json:"compliance_scores"`
	TrendAnalysis      TrendAnalysis       `json:"trend_analysis"`
	TopRisks          []Finding           `json:"top_risks"`
	ImprovementAreas  []string            `json:"improvement_areas"`
}

type TrendAnalysis struct {
	FindingsTrend      string  `json:"findings_trend"` // increasing, decreasing, stable
	SecurityScoreTrend string  `json:"security_score_trend"`
	NewFindings        int     `json:"new_findings"`
	ResolvedFindings   int     `json:"resolved_findings"`
	PercentageChange   float64 `json:"percentage_change"`
}

type ReportSection struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"` // summary, findings, compliance, trends
	Data        map[string]interface{} `json:"data"`
	Charts      []Chart                `json:"charts"`
}

type Chart struct {
	ID     string                 `json:"id"`
	Type   string                 `json:"type"` // bar, pie, line, scatter
	Title  string                 `json:"title"`
	Data   map[string]interface{} `json:"data"`
	Config map[string]interface{} `json:"config"`
}

type Recommendation struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Priority    string   `json:"priority"` // critical, high, medium, low
	Category    string   `json:"category"`
	Effort      string   `json:"effort"` // low, medium, high
	Impact      string   `json:"impact"` // low, medium, high
	Timeline    string   `json:"timeline"`
	Resources   []string `json:"resources"`
	Steps       []string `json:"steps"`
}

type ReportAppendix struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"` // data, methodology, glossary
	Content     map[string]interface{} `json:"content"`
}

// Configuration models for assessment rules

type SecurityRule struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Description     string            `json:"description"`
	Category        string            `json:"category"`
	Severity        string            `json:"severity"`
	Provider        string            `json:"provider"`
	Service         string            `json:"service"`
	ResourceType    string            `json:"resource_type"`
	CheckFunction   string            `json:"check_function"`
	Parameters      map[string]string `json:"parameters"`
	Compliance      []ComplianceTag   `json:"compliance"`
	References      []string          `json:"references"`
	Enabled         bool              `json:"enabled"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
}