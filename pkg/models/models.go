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

type GuardDutyDetector struct {
	DetectorID    string            `json:"detector_id"`
	Status        string            `json:"status"`
	ServiceRole   string            `json:"service_role"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	Region        string            `json:"region"`
	FindingFormat string            `json:"finding_format"`
	Tags          map[string]string `json:"tags"`
}

type GuardDutyFinding struct {
	ID          string                 `json:"id"`
	ARN         string                 `json:"arn"`
	Type        string                 `json:"type"`
	Region      string                 `json:"region"`
	Partition   string                 `json:"partition"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
	Severity    float64                `json:"severity"`
	Confidence  float64                `json:"confidence"`
	Title       string                 `json:"title"`
	Description string                 `json:"description"`
	Service     GuardDutyService       `json:"service"`
	Resource    GuardDutyResource      `json:"resource"`
	SchemaVersion string               `json:"schema_version"`
}

type GuardDutyService struct {
	Action          GuardDutyAction    `json:"action"`
	Evidence        GuardDutyEvidence  `json:"evidence"`
	Archived        bool               `json:"archived"`
	Count           int                `json:"count"`
	DetectorID      string             `json:"detector_id"`
	EventFirstSeen  time.Time          `json:"event_first_seen"`
	EventLastSeen   time.Time          `json:"event_last_seen"`
	ResourceRole    string             `json:"resource_role"`
	ServiceName     string             `json:"service_name"`
}

type GuardDutyAction struct {
	ActionType           string                   `json:"action_type"`
	AwsApiCallAction     *GuardDutyAPICallAction  `json:"aws_api_call_action,omitempty"`
	DNSRequestAction     *GuardDutyDNSAction      `json:"dns_request_action,omitempty"`
	NetworkConnectionAction *GuardDutyNetworkAction `json:"network_connection_action,omitempty"`
	PortProbeAction      *GuardDutyPortProbeAction `json:"port_probe_action,omitempty"`
}

type GuardDutyAPICallAction struct {
	API                 string                    `json:"api"`
	CallerType          string                    `json:"caller_type"`
	DomainDetails       GuardDutyDomainDetails    `json:"domain_details"`
	RemoteIpDetails     GuardDutyRemoteIPDetails  `json:"remote_ip_details"`
	ServiceName         string                    `json:"service_name"`
	RemoteAccountDetails GuardDutyRemoteAccountDetails `json:"remote_account_details"`
}

type GuardDutyDNSAction struct {
	Domain  string `json:"domain"`
	Protocol string `json:"protocol"`
	Blocked bool   `json:"blocked"`
}

type GuardDutyNetworkAction struct {
	ConnectionDirection string                   `json:"connection_direction"`
	LocalPortDetails    GuardDutyPortDetails     `json:"local_port_details"`
	Protocol            string                   `json:"protocol"`
	LocalIpDetails      GuardDutyLocalIPDetails  `json:"local_ip_details"`
	RemoteIpDetails     GuardDutyRemoteIPDetails `json:"remote_ip_details"`
	RemotePortDetails   GuardDutyPortDetails     `json:"remote_port_details"`
	Blocked             bool                     `json:"blocked"`
}

type GuardDutyPortProbeAction struct {
	Blocked          bool                     `json:"blocked"`
	PortProbeDetails []GuardDutyPortDetails   `json:"port_probe_details"`
}

type GuardDutyEvidence struct {
	ThreatIntelligenceDetails []GuardDutyThreatIntelDetails `json:"threat_intelligence_details"`
}

type GuardDutyThreatIntelDetails struct {
	ThreatListName string   `json:"threat_list_name"`
	ThreatNames    []string `json:"threat_names"`
}

type GuardDutyResource struct {
	AccessKeyDetails     *GuardDutyAccessKeyDetails     `json:"access_key_details,omitempty"`
	S3BucketDetails      []GuardDutyS3BucketDetails     `json:"s3_bucket_details,omitempty"`
	InstanceDetails      *GuardDutyInstanceDetails      `json:"instance_details,omitempty"`
	EksClusterDetails    *GuardDutyEKSClusterDetails    `json:"eks_cluster_details,omitempty"`
	KubernetesDetails    *GuardDutyKubernetesDetails    `json:"kubernetes_details,omitempty"`
	ResourceType         string                         `json:"resource_type"`
}

type GuardDutyAccessKeyDetails struct {
	AccessKeyID  string `json:"access_key_id"`
	PrincipalID  string `json:"principal_id"`
	UserName     string `json:"user_name"`
	UserType     string `json:"user_type"`
}

type GuardDutyS3BucketDetails struct {
	ARN                    string                 `json:"arn"`
	Name                   string                 `json:"name"`
	Type                   string                 `json:"type"`
	CreatedAt              time.Time              `json:"created_at"`
	Owner                  GuardDutyOwner         `json:"owner"`
	Tags                   []GuardDutyTag         `json:"tags"`
	DefaultServerSideEncryption GuardDutyEncryption `json:"default_server_side_encryption"`
	PublicReadAccess       bool                   `json:"public_read_access"`
	PublicWriteAccess      bool                   `json:"public_write_access"`
}

type GuardDutyInstanceDetails struct {
	AvailabilityZone   string                    `json:"availability_zone"`
	IamInstanceProfile GuardDutyIAMInstanceProfile `json:"iam_instance_profile"`
	ImageDescription   string                    `json:"image_description"`
	ImageID            string                    `json:"image_id"`
	InstanceID         string                    `json:"instance_id"`
	InstanceState      string                    `json:"instance_state"`
	InstanceType       string                    `json:"instance_type"`
	OutpostArn         string                    `json:"outpost_arn"`
	LaunchTime         time.Time                 `json:"launch_time"`
	NetworkInterfaces  []GuardDutyNetworkInterface `json:"network_interfaces"`
	Platform           string                    `json:"platform"`
	ProductCodes       []GuardDutyProductCode    `json:"product_codes"`
	Tags               []GuardDutyTag            `json:"tags"`
}

type GuardDutyEKSClusterDetails struct {
	Name      string             `json:"name"`
	ARN       string             `json:"arn"`
	VpcID     string             `json:"vpc_id"`
	Status    string             `json:"status"`
	Tags      []GuardDutyTag     `json:"tags"`
	CreatedAt time.Time          `json:"created_at"`
}

type GuardDutyKubernetesDetails struct {
	KubernetesUserDetails    GuardDutyKubernetesUserDetails    `json:"kubernetes_user_details"`
	KubernetesWorkloadDetails GuardDutyKubernetesWorkloadDetails `json:"kubernetes_workload_details"`
}

type GuardDutyKubernetesUserDetails struct {
	Username string   `json:"username"`
	UID      string   `json:"uid"`
	Groups   []string `json:"groups"`
}

type GuardDutyKubernetesWorkloadDetails struct {
	Name         string           `json:"name"`
	Type         string           `json:"type"`
	UID          string           `json:"uid"`
	Namespace    string           `json:"namespace"`
	HostNetwork  bool             `json:"host_network"`
	Containers   []GuardDutyContainer `json:"containers"`
	Volumes      []GuardDutyVolume    `json:"volumes"`
}

type GuardDutyContainer struct {
	ContainerRuntime string `json:"container_runtime"`
	ID               string `json:"id"`
	Name             string `json:"name"`
	Image            string `json:"image"`
	ImagePrefix      string `json:"image_prefix"`
	VolumeMounts     []GuardDutyVolumeMount `json:"volume_mounts"`
	SecurityContext  GuardDutySecurityContext `json:"security_context"`
}

type GuardDutyVolume struct {
	Name       string                    `json:"name"`
	HostPath   GuardDutyHostPath         `json:"host_path"`
}

type GuardDutyVolumeMount struct {
	Name      string `json:"name"`
	MountPath string `json:"mount_path"`
}

type GuardDutySecurityContext struct {
	Privileged bool `json:"privileged"`
}

type GuardDutyHostPath struct {
	Path string `json:"path"`
}

type GuardDutyOwner struct {
	ID string `json:"id"`
}

type GuardDutyTag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type GuardDutyEncryption struct {
	EncryptionType string `json:"encryption_type"`
	KMSMasterKeyARN string `json:"kms_master_key_arn"`
}

type GuardDutyIAMInstanceProfile struct {
	ARN string `json:"arn"`
	ID  string `json:"id"`
}

type GuardDutyNetworkInterface struct {
	IPv6Addresses     []string                 `json:"ipv6_addresses"`
	NetworkInterfaceID string                  `json:"network_interface_id"`
	PrivateDNSName    string                   `json:"private_dns_name"`
	PrivateIPAddress  string                   `json:"private_ip_address"`
	PrivateIPAddresses []GuardDutyPrivateIPAddress `json:"private_ip_addresses"`
	PublicDNSName     string                   `json:"public_dns_name"`
	PublicIP          string                   `json:"public_ip"`
	SecurityGroups    []GuardDutySecurityGroup `json:"security_groups"`
	SubnetID          string                   `json:"subnet_id"`
	VpcID             string                   `json:"vpc_id"`
}

type GuardDutyPrivateIPAddress struct {
	PrivateDNSName   string `json:"private_dns_name"`
	PrivateIPAddress string `json:"private_ip_address"`
}

type GuardDutySecurityGroup struct {
	GroupID   string `json:"group_id"`
	GroupName string `json:"group_name"`
}

type GuardDutyProductCode struct {
	Code        string `json:"code"`
	ProductType string `json:"product_type"`
}

type GuardDutyDomainDetails struct {
	Domain string `json:"domain"`
}

type GuardDutyRemoteIPDetails struct {
	City         GuardDutyCity         `json:"city"`
	Country      GuardDutyCountry      `json:"country"`
	GeoLocation  GuardDutyGeoLocation  `json:"geo_location"`
	IPAddressV4  string                `json:"ip_address_v4"`
	IPAddressV6  string                `json:"ip_address_v6"`
	ISP          string                `json:"isp"`
	Organization GuardDutyOrganization `json:"organization"`
}

type GuardDutyLocalIPDetails struct {
	IPAddressV4 string `json:"ip_address_v4"`
	IPAddressV6 string `json:"ip_address_v6"`
}

type GuardDutyPortDetails struct {
	Port     int    `json:"port"`
	PortName string `json:"port_name"`
}

type GuardDutyRemoteAccountDetails struct {
	AccountID   string `json:"account_id"`
	Affiliated  bool   `json:"affiliated"`
}

type GuardDutyCity struct {
	CityName string `json:"city_name"`
}

type GuardDutyCountry struct {
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
}

type GuardDutyGeoLocation struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

type GuardDutyOrganization struct {
	ASN    string `json:"asn"`
	ASNOrg string `json:"asn_org"`
	ISP    string `json:"isp"`
	Org    string `json:"org"`
}

type SecurityHub struct {
	HubARN           string            `json:"hub_arn"`
	SubscribedAt     time.Time         `json:"subscribed_at"`
	AutoEnableControls bool            `json:"auto_enable_controls"`
	ControlFindingGenerator string      `json:"control_finding_generator"`
	Tags             map[string]string `json:"tags"`
}

type SecurityHubFinding struct {
	SchemaVersion        string                      `json:"schema_version"`
	ID                   string                      `json:"id"`
	ProductARN           string                      `json:"product_arn"`
	ProductName          string                      `json:"product_name"`
	CompanyName          string                      `json:"company_name"`
	Region               string                      `json:"region"`
	GeneratorID          string                      `json:"generator_id"`
	AWSACCOUNTID         string                      `json:"aws_account_id"`
	Types                []string                    `json:"types"`
	FirstObservedAt      time.Time                   `json:"first_observed_at"`
	LastObservedAt       time.Time                   `json:"last_observed_at"`
	CreatedAt            time.Time                   `json:"created_at"`
	UpdatedAt            time.Time                   `json:"updated_at"`
	Severity             SecurityHubSeverity         `json:"severity"`
	Confidence           int                         `json:"confidence"`
	Criticality          int                         `json:"criticality"`
	Title                string                      `json:"title"`
	Description          string                      `json:"description"`
	Remediation          SecurityHubRemediation      `json:"remediation"`
	SourceURL            string                      `json:"source_url"`
	ProductFields        map[string]string           `json:"product_fields"`
	UserDefinedFields    map[string]string           `json:"user_defined_fields"`
	Malware              []SecurityHubMalware        `json:"malware"`
	Network              SecurityHubNetwork          `json:"network"`
	NetworkPath          []SecurityHubNetworkPathComponent `json:"network_path"`
	Process              SecurityHubProcess          `json:"process"`
	ThreatIntelIndicators []SecurityHubThreatIntelIndicator `json:"threat_intel_indicators"`
	Resources            []SecurityHubResource       `json:"resources"`
	Compliance           SecurityHubCompliance       `json:"compliance"`
	VerificationState    string                      `json:"verification_state"`
	WorkflowState        string                      `json:"workflow_state"`
	Workflow             SecurityHubWorkflow         `json:"workflow"`
	RecordState          string                      `json:"record_state"`
	RelatedFindings      []SecurityHubRelatedFinding `json:"related_findings"`
	Note                 SecurityHubNote             `json:"note"`
	Vulnerabilities      []SecurityHubVulnerability  `json:"vulnerabilities"`
	PatchSummary         SecurityHubPatchSummary     `json:"patch_summary"`
	Action               SecurityHubAction           `json:"action"`
	FindingProviderFields SecurityHubFindingProviderFields `json:"finding_provider_fields"`
}

type SecurityHubSeverity struct {
	Product    float64 `json:"product"`
	Label      string  `json:"label"`
	Normalized int     `json:"normalized"`
	Original   string  `json:"original"`
}

type SecurityHubRemediation struct {
	Recommendation SecurityHubRecommendation `json:"recommendation"`
}

type SecurityHubRecommendation struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

type SecurityHubMalware struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Path  string `json:"path"`
	State string `json:"state"`
}

type SecurityHubNetwork struct {
	Direction        string `json:"direction"`
	Protocol         string `json:"protocol"`
	OpenPortRange    SecurityHubPortRange `json:"open_port_range"`
	SourceIP         string `json:"source_ip"`
	SourceIPV6       string `json:"source_ipv6"`
	SourcePort       int    `json:"source_port"`
	SourceDomain     string `json:"source_domain"`
	SourceMac        string `json:"source_mac"`
	DestinationIP    string `json:"destination_ip"`
	DestinationIPV6  string `json:"destination_ipv6"`
	DestinationPort  int    `json:"destination_port"`
	DestinationDomain string `json:"destination_domain"`
}

type SecurityHubPortRange struct {
	Begin int `json:"begin"`
	End   int `json:"end"`
}

type SecurityHubNetworkPathComponent struct {
	ComponentID   string                           `json:"component_id"`
	ComponentType string                           `json:"component_type"`
	Egress        SecurityHubNetworkHeader         `json:"egress"`
	Ingress       SecurityHubNetworkHeader         `json:"ingress"`
}

type SecurityHubNetworkHeader struct {
	Protocol            string                         `json:"protocol"`
	Destination         SecurityHubNetworkPathComponentDetails `json:"destination"`
	Source              SecurityHubNetworkPathComponentDetails `json:"source"`
}

type SecurityHubNetworkPathComponentDetails struct {
	Address   []string           `json:"address"`
	PortRanges []SecurityHubPortRange `json:"port_ranges"`
}

type SecurityHubProcess struct {
	Name            string    `json:"name"`
	Path            string    `json:"path"`
	PID             int       `json:"pid"`
	ParentPID       int       `json:"parent_pid"`
	LaunchedAt      time.Time `json:"launched_at"`
	TerminatedAt    time.Time `json:"terminated_at"`
}

type SecurityHubThreatIntelIndicator struct {
	Type       string    `json:"type"`
	Value      string    `json:"value"`
	Category   string    `json:"category"`
	LastObservedAt time.Time `json:"last_observed_at"`
	Source     string    `json:"source"`
	SourceURL  string    `json:"source_url"`
}

type SecurityHubResource struct {
	Type        string                        `json:"type"`
	ID          string                        `json:"id"`
	Partition   string                        `json:"partition"`
	Region      string                        `json:"region"`
	ResourceRole string                       `json:"resource_role"`
	Tags        map[string]string             `json:"tags"`
	DataClassification SecurityHubDataClassification `json:"data_classification"`
	Details     SecurityHubResourceDetails    `json:"details"`
}

type SecurityHubDataClassification struct {
	DetailedResultsLocation string                               `json:"detailed_results_location"`
	Result                  SecurityHubClassificationResult     `json:"result"`
}

type SecurityHubClassificationResult struct {
	MimeType                    string                         `json:"mime_type"`
	SizeClassified              int64                          `json:"size_classified"`
	AdditionalOccurrences       bool                           `json:"additional_occurrences"`
	Status                      SecurityHubClassificationStatus `json:"status"`
	SensitiveData               []SecurityHubSensitiveDataDetections `json:"sensitive_data"`
	CustomDataIdentifiers       SecurityHubCustomDataIdentifiersDetections `json:"custom_data_identifiers"`
}

type SecurityHubClassificationStatus struct {
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

type SecurityHubSensitiveDataDetections struct {
	Category    string                             `json:"category"`
	Detections  []SecurityHubSensitiveDataDetection `json:"detections"`
	TotalCount  int64                              `json:"total_count"`
}

type SecurityHubSensitiveDataDetection struct {
	Type       string                         `json:"type"`
	Count      int64                          `json:"count"`
	Occurrences SecurityHubOccurrences        `json:"occurrences"`
}

type SecurityHubOccurrences struct {
	LineRanges []SecurityHubRange `json:"line_ranges"`
	OffsetRanges []SecurityHubRange `json:"offset_ranges"`
	Pages      []SecurityHubPage   `json:"pages"`
	Records    []SecurityHubRecord `json:"records"`
	Cells      []SecurityHubCell   `json:"cells"`
}

type SecurityHubRange struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
	StartColumn int64 `json:"start_column"`
}

type SecurityHubPage struct {
	PageNumber int64              `json:"page_number"`
	LineRange  SecurityHubRange   `json:"line_range"`
	OffsetRange SecurityHubRange  `json:"offset_range"`
}

type SecurityHubRecord struct {
	JsonPath    string `json:"json_path"`
	RecordIndex int64  `json:"record_index"`
}

type SecurityHubCell struct {
	Column     int64  `json:"column"`
	Row        int64  `json:"row"`
	ColumnName string `json:"column_name"`
}

type SecurityHubCustomDataIdentifiersDetections struct {
	Detections  []SecurityHubCustomDataIdentifiersResult `json:"detections"`
	TotalCount  int64                                   `json:"total_count"`
}

type SecurityHubCustomDataIdentifiersResult struct {
	ARN         string                 `json:"arn"`
	Name        string                 `json:"name"`
	Count       int64                  `json:"count"`
	Occurrences SecurityHubOccurrences `json:"occurrences"`
}

type SecurityHubResourceDetails struct {
	AwsAutoScalingAutoScalingGroup interface{} `json:"aws_auto_scaling_auto_scaling_group,omitempty"`
	AwsCodeBuildProject           interface{} `json:"aws_code_build_project,omitempty"`
	AwsCloudFrontDistribution     interface{} `json:"aws_cloud_front_distribution,omitempty"`
	AwsEc2Instance                interface{} `json:"aws_ec2_instance,omitempty"`
	AwsEc2NetworkInterface        interface{} `json:"aws_ec2_network_interface,omitempty"`
	AwsEc2SecurityGroup           interface{} `json:"aws_ec2_security_group,omitempty"`
	AwsEc2Volume                  interface{} `json:"aws_ec2_volume,omitempty"`
	AwsEc2Vpc                     interface{} `json:"aws_ec2_vpc,omitempty"`
	AwsEc2Eip                     interface{} `json:"aws_ec2_eip,omitempty"`
	AwsElbv2LoadBalancer          interface{} `json:"aws_elbv2_load_balancer,omitempty"`
	AwsElasticSearchDomain        interface{} `json:"aws_elasticsearch_domain,omitempty"`
	AwsS3Bucket                   interface{} `json:"aws_s3_bucket,omitempty"`
	AwsS3AccountPublicAccessBlock interface{} `json:"aws_s3_account_public_access_block,omitempty"`
	AwsS3Object                   interface{} `json:"aws_s3_object,omitempty"`
	AwsSecretsManagerSecret       interface{} `json:"aws_secrets_manager_secret,omitempty"`
	AwsIamUser                    interface{} `json:"aws_iam_user,omitempty"`
	AwsIamPolicy                  interface{} `json:"aws_iam_policy,omitempty"`
	AwsApiGatewayV2Stage          interface{} `json:"aws_api_gateway_v2_stage,omitempty"`
	AwsApiGatewayV2Api            interface{} `json:"aws_api_gateway_v2_api,omitempty"`
	AwsDynamoDbTable              interface{} `json:"aws_dynamo_db_table,omitempty"`
	AwsApiGatewayStage            interface{} `json:"aws_api_gateway_stage,omitempty"`
	AwsApiGatewayRestApi          interface{} `json:"aws_api_gateway_rest_api,omitempty"`
	AwsCloudTrailTrail            interface{} `json:"aws_cloud_trail_trail,omitempty"`
	AwsSSMPatchCompliance         interface{} `json:"aws_ssm_patch_compliance,omitempty"`
	AwsCertificateManagerCertificate interface{} `json:"aws_certificate_manager_certificate,omitempty"`
	AwsRedshiftCluster            interface{} `json:"aws_redshift_cluster,omitempty"`
	AwsElbLoadBalancer            interface{} `json:"aws_elb_load_balancer,omitempty"`
	AwsIamGroup                   interface{} `json:"aws_iam_group,omitempty"`
	AwsIamRole                    interface{} `json:"aws_iam_role,omitempty"`
	AwsKmsKey                     interface{} `json:"aws_kms_key,omitempty"`
	AwsLambdaFunction             interface{} `json:"aws_lambda_function,omitempty"`
	AwsLambdaLayerVersion         interface{} `json:"aws_lambda_layer_version,omitempty"`
	AwsRdsDbInstance              interface{} `json:"aws_rds_db_instance,omitempty"`
	AwsRdsDbSnapshot              interface{} `json:"aws_rds_db_snapshot,omitempty"`
	AwsRdsDbClusterSnapshot       interface{} `json:"aws_rds_db_cluster_snapshot,omitempty"`
	AwsRdsDbCluster               interface{} `json:"aws_rds_db_cluster,omitempty"`
	AwsEcsCluster                 interface{} `json:"aws_ecs_cluster,omitempty"`
	AwsEcsContainer               interface{} `json:"aws_ecs_container,omitempty"`
	AwsEcsTaskDefinition          interface{} `json:"aws_ecs_task_definition,omitempty"`
	Container                     interface{} `json:"container,omitempty"`
	Other                         map[string]string `json:"other,omitempty"`
}

type SecurityHubCompliance struct {
	Status             string                            `json:"status"`
	RelatedRequirements []string                         `json:"related_requirements"`
	StatusReasons      []SecurityHubStatusReason        `json:"status_reasons"`
	AssociatedStandards []SecurityHubAssociatedStandard `json:"associated_standards"`
}

type SecurityHubStatusReason struct {
	ReasonCode  string `json:"reason_code"`
	Description string `json:"description"`
}

type SecurityHubAssociatedStandard struct {
	StandardsID string `json:"standards_id"`
}

type SecurityHubWorkflow struct {
	Status string `json:"status"`
}

type SecurityHubRelatedFinding struct {
	ProductARN string `json:"product_arn"`
	ID         string `json:"id"`
}

type SecurityHubNote struct {
	Text      string    `json:"text"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SecurityHubVulnerability struct {
	ID                    string                          `json:"id"`
	VulnerablePackages    []SecurityHubSoftwarePackage    `json:"vulnerable_packages"`
	CVSS                  []SecurityHubCvss               `json:"cvss"`
	RelatedVulnerabilities []string                       `json:"related_vulnerabilities"`
	Vendor                SecurityHubVulnerabilityVendor  `json:"vendor"`
	ReferenceUrls         []string                        `json:"reference_urls"`
}

type SecurityHubSoftwarePackage struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Epoch           string `json:"epoch"`
	Release         string `json:"release"`
	Architecture    string `json:"architecture"`
	PackageManager  string `json:"package_manager"`
	FilePath        string `json:"file_path"`
}

type SecurityHubCvss struct {
	Version        string  `json:"version"`
	BaseScore      float64 `json:"base_score"`
	BaseVector     string  `json:"base_vector"`
	Source         string  `json:"source"`
	Adjustments    []SecurityHubAdjustment `json:"adjustments"`
}

type SecurityHubAdjustment struct {
	Metric string  `json:"metric"`
	Reason string  `json:"reason"`
}

type SecurityHubVulnerabilityVendor struct {
	Name            string    `json:"name"`
	URL             string    `json:"url"`
	VendorSeverity  string    `json:"vendor_severity"`
	VendorCreatedAt time.Time `json:"vendor_created_at"`
	VendorUpdatedAt time.Time `json:"vendor_updated_at"`
}

type SecurityHubPatchSummary struct {
	ID                    string                   `json:"id"`
	InstalledCount        int                      `json:"installed_count"`
	MissingCount          int                      `json:"missing_count"`
	FailedCount           int                      `json:"failed_count"`
	InstalledOtherCount   int                      `json:"installed_other_count"`
	InstalledRejectedCount int                     `json:"installed_rejected_count"`
	InstalledPendingReboot int                     `json:"installed_pending_reboot"`
	OperationStartTime    time.Time                `json:"operation_start_time"`
	OperationEndTime      time.Time                `json:"operation_end_time"`
	RebootOption          string                   `json:"reboot_option"`
	Operation             string                   `json:"operation"`
}

type SecurityHubAction struct {
	ActionType           string                           `json:"action_type"`
	NetworkConnectionAction *SecurityHubNetworkConnectionAction `json:"network_connection_action,omitempty"`
	AwsApiCallAction     *SecurityHubAwsApiCallAction     `json:"aws_api_call_action,omitempty"`
	DnsRequestAction     *SecurityHubDnsRequestAction     `json:"dns_request_action,omitempty"`
	PortProbeAction      *SecurityHubPortProbeAction      `json:"port_probe_action,omitempty"`
}

type SecurityHubNetworkConnectionAction struct {
	ConnectionDirection   string                      `json:"connection_direction"`
	RemoteIpDetails       SecurityHubActionRemoteIpDetails `json:"remote_ip_details"`
	RemotePortDetails     SecurityHubActionRemotePortDetails `json:"remote_port_details"`
	LocalPortDetails      SecurityHubActionLocalPortDetails `json:"local_port_details"`
	Protocol              string                      `json:"protocol"`
	Blocked               bool                        `json:"blocked"`
}

type SecurityHubAwsApiCallAction struct {
	Api                  string                          `json:"api"`
	ServiceName          string                          `json:"service_name"`
	CallerType           string                          `json:"caller_type"`
	RemoteIpDetails      SecurityHubActionRemoteIpDetails `json:"remote_ip_details"`
	DomainDetails        SecurityHubActionDomainDetails  `json:"domain_details"`
	AffectedResources    map[string]string               `json:"affected_resources"`
	FirstSeen            time.Time                       `json:"first_seen"`
	LastSeen             time.Time                       `json:"last_seen"`
}

type SecurityHubDnsRequestAction struct {
	Domain   string `json:"domain"`
	Protocol string `json:"protocol"`
	Blocked  bool   `json:"blocked"`
}

type SecurityHubPortProbeAction struct {
	PortProbeDetails []SecurityHubActionRemotePortDetails `json:"port_probe_details"`
	Blocked          bool                                 `json:"blocked"`
}

type SecurityHubActionRemoteIpDetails struct {
	IpAddressV4  string                          `json:"ip_address_v4"`
	IpAddressV6  string                          `json:"ip_address_v6"`
	Organization SecurityHubActionOrganization   `json:"organization"`
	Country      SecurityHubActionCountry        `json:"country"`
	City         SecurityHubActionCity           `json:"city"`
	GeoLocation  SecurityHubActionGeoLocation    `json:"geo_location"`
}

type SecurityHubActionRemotePortDetails struct {
	Port     int    `json:"port"`
	PortName string `json:"port_name"`
}

type SecurityHubActionLocalPortDetails struct {
	Port     int    `json:"port"`
	PortName string `json:"port_name"`
}

type SecurityHubActionDomainDetails struct {
	Domain string `json:"domain"`
}

type SecurityHubActionOrganization struct {
	ASN    int    `json:"asn"`
	ASNOrg string `json:"asn_org"`
	ISP    string `json:"isp"`
	Org    string `json:"org"`
}

type SecurityHubActionCountry struct {
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
}

type SecurityHubActionCity struct {
	CityName string `json:"city_name"`
}

type SecurityHubActionGeoLocation struct {
	Lat float64 `json:"lat"`
	Lon float64 `json:"lon"`
}

type SecurityHubFindingProviderFields struct {
	Confidence   int                     `json:"confidence"`
	Criticality  int                     `json:"criticality"`
	RelatedFindings []SecurityHubRelatedFinding `json:"related_findings"`
	Severity     SecurityHubSeverity     `json:"severity"`
	Types        []string                `json:"types"`
}

type SecurityHubStandard struct {
	StandardsArn          string    `json:"standards_arn"`
	Name                  string    `json:"name"`
	Description           string    `json:"description"`
	EnabledByDefault      bool      `json:"enabled_by_default"`
	StandardsManagedBy    SecurityHubStandardsManagedBy `json:"standards_managed_by"`
}

type SecurityHubStandardsManagedBy struct {
	Company     string `json:"company"`
	Product     string `json:"product"`
}

type SecurityHubControl struct {
	StandardsControlArn   string                     `json:"standards_control_arn"`
	ControlStatus         string                     `json:"control_status"`
	DisabledReason        string                     `json:"disabled_reason"`
	ControlStatusUpdatedAt time.Time                 `json:"control_status_updated_at"`
	ControlID             string                     `json:"control_id"`
	Title                 string                     `json:"title"`
	Description           string                     `json:"description"`
	RemediationURL        string                     `json:"remediation_url"`
	SeverityRating        string                     `json:"severity_rating"`
	RelatedRequirements   []string                   `json:"related_requirements"`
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