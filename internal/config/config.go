package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"
)

type Config struct {
	Environment string      `mapstructure:"environment"`
	LogLevel    string      `mapstructure:"log_level"`
	Server      ServerConfig `mapstructure:"server"`
	AWS         AWSConfig   `mapstructure:"aws"`
	Azure       AzureConfig `mapstructure:"azure"`
	GCP         GCPConfig   `mapstructure:"gcp"`
	Assessment  AssessmentConfig `mapstructure:"assessment"`
	Reporting   ReportingConfig  `mapstructure:"reporting"`
	Remediation RemediationConfig `mapstructure:"remediation"`
}

type ServerConfig struct {
	Host         string `mapstructure:"host"`
	Port         int    `mapstructure:"port"`
	ReadTimeout  int    `mapstructure:"read_timeout"`
	WriteTimeout int    `mapstructure:"write_timeout"`
	TLSEnabled   bool   `mapstructure:"tls_enabled"`
	CertFile     string `mapstructure:"cert_file"`
	KeyFile      string `mapstructure:"key_file"`
}

type AWSConfig struct {
	Profile           string   `mapstructure:"profile"`
	Region            string   `mapstructure:"region"`
	Regions           []string `mapstructure:"regions"`
	AssumeRoleARN     string   `mapstructure:"assume_role_arn"`
	ExternalID        string   `mapstructure:"external_id"`
	SessionName       string   `mapstructure:"session_name"`
	MaxRetries        int      `mapstructure:"max_retries"`
	RequestTimeout    int      `mapstructure:"request_timeout"`
	IncludeServices   []string `mapstructure:"include_services"`
	ExcludeServices   []string `mapstructure:"exclude_services"`
}

type AzureConfig struct {
	SubscriptionID   string   `mapstructure:"subscription_id"`
	TenantID         string   `mapstructure:"tenant_id"`
	ClientID         string   `mapstructure:"client_id"`
	ClientSecret     string   `mapstructure:"client_secret"`
	ResourceGroups   []string `mapstructure:"resource_groups"`
	Locations        []string `mapstructure:"locations"`
	IncludeServices  []string `mapstructure:"include_services"`
	ExcludeServices  []string `mapstructure:"exclude_services"`
}

type GCPConfig struct {
	ProjectID          string   `mapstructure:"project_id"`
	ServiceAccountFile string   `mapstructure:"service_account_file"`
	ServiceAccountKey  string   `mapstructure:"service_account_key"`
	Regions            []string `mapstructure:"regions"`
	IncludeServices    []string `mapstructure:"include_services"`
	ExcludeServices    []string `mapstructure:"exclude_services"`
}

type AssessmentConfig struct {
	MaxConcurrency    int      `mapstructure:"max_concurrency"`
	Timeout           int      `mapstructure:"timeout"`
	RetryAttempts     int      `mapstructure:"retry_attempts"`
	SeverityLevels    []string `mapstructure:"severity_levels"`
	ComplianceFrameworks []string `mapstructure:"compliance_frameworks"`
	CustomRules       []CustomRule `mapstructure:"custom_rules"`
}

type CustomRule struct {
	ID          string   `mapstructure:"id"`
	Name        string   `mapstructure:"name"`
	Description string   `mapstructure:"description"`
	Severity    string   `mapstructure:"severity"`
	Category    string   `mapstructure:"category"`
	Provider    string   `mapstructure:"provider"`
	Service     string   `mapstructure:"service"`
	Check       string   `mapstructure:"check"`
	Remediation string   `mapstructure:"remediation"`
	Tags        []string `mapstructure:"tags"`
}

type ReportingConfig struct {
	OutputDirectory  string            `mapstructure:"output_directory"`
	Templates        map[string]string `mapstructure:"templates"`
	SupportedFormats []string          `mapstructure:"supported_formats"`
	IncludeRaw       bool              `mapstructure:"include_raw"`
	CompressOutput   bool              `mapstructure:"compress_output"`
	Retention        int               `mapstructure:"retention_days"`
}

type RemediationConfig struct {
	DryRunDefault    bool              `mapstructure:"dry_run_default"`
	AutoApprove      bool              `mapstructure:"auto_approve"`
	SeverityThreshold string           `mapstructure:"severity_threshold"`
	BackupEnabled    bool              `mapstructure:"backup_enabled"`
	BackupDirectory  string            `mapstructure:"backup_directory"`
	ExcludeResources []string          `mapstructure:"exclude_resources"`
	TerraformBinary  string            `mapstructure:"terraform_binary"`
	AnsibleBinary    string            `mapstructure:"ansible_binary"`
	CustomPlaybooks  map[string]string `mapstructure:"custom_playbooks"`
}

var defaultConfig = Config{
	Environment: "development",
	LogLevel:    "info",
	Server: ServerConfig{
		Host:         "0.0.0.0",
		Port:         8080,
		ReadTimeout:  30,
		WriteTimeout: 30,
		TLSEnabled:   false,
	},
	AWS: AWSConfig{
		Profile:        "default",
		Region:         "us-east-1",
		Regions:        []string{"us-east-1", "us-west-2"},
		MaxRetries:     3,
		RequestTimeout: 30,
		IncludeServices: []string{
			"ec2", "s3", "iam", "cloudtrail", "cloudformation",
			"rds", "lambda", "ecs", "eks", "vpc",
		},
	},
	Azure: AzureConfig{
		Locations: []string{"eastus", "westus2", "centralus"},
		IncludeServices: []string{
			"virtualmachines", "storageaccounts", "keyvault",
			"sqlservers", "networkinterfaces", "networksecuritygroups",
		},
	},
	GCP: GCPConfig{
		Regions: []string{"us-central1", "us-east1", "us-west1"},
		IncludeServices: []string{
			"compute", "storage", "cloudsql", "iam",
			"kubernetes", "functions", "vpc",
		},
	},
	Assessment: AssessmentConfig{
		MaxConcurrency:   10,
		Timeout:          300,
		RetryAttempts:    3,
		SeverityLevels:   []string{"critical", "high", "medium", "low", "info"},
		ComplianceFrameworks: []string{"CIS", "NIST", "ISO27001", "SOC2", "PCI-DSS"},
	},
	Reporting: ReportingConfig{
		OutputDirectory:  "./reports",
		SupportedFormats: []string{"json", "yaml", "html", "pdf", "csv"},
		IncludeRaw:       false,
		CompressOutput:   true,
		Retention:        30,
		Templates: map[string]string{
			"executive":  "templates/executive.html",
			"technical":  "templates/technical.html",
			"compliance": "templates/compliance.html",
		},
	},
	Remediation: RemediationConfig{
		DryRunDefault:     true,
		AutoApprove:       false,
		SeverityThreshold: "high",
		BackupEnabled:     true,
		BackupDirectory:   "./backups",
		TerraformBinary:   "terraform",
		AnsibleBinary:     "ansible-playbook",
	},
}

func Load() (*Config, error) {
	v := viper.New()
	
	// Set default values
	setDefaults(v)
	
	// Configuration file paths to search
	v.SetConfigName("config")
	v.SetConfigType("yaml")
	v.AddConfigPath(".")
	v.AddConfigPath("./config")
	v.AddConfigPath("$HOME/.cloud-security-auditor")
	v.AddConfigPath("/etc/cloud-security-auditor")
	
	// Environment variables
	v.SetEnvPrefix("CSA")
	v.AutomaticEnv()
	
	// Read configuration file
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
	}
	
	var config Config
	if err := v.Unmarshal(&config); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}
	
	// Validate configuration
	if err := validateConfig(&config); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	
	// Create required directories
	if err := createDirectories(&config); err != nil {
		return nil, fmt.Errorf("failed to create directories: %w", err)
	}
	
	return &config, nil
}

func setDefaults(v *viper.Viper) {
	// Environment
	v.SetDefault("environment", defaultConfig.Environment)
	v.SetDefault("log_level", defaultConfig.LogLevel)
	
	// Server
	v.SetDefault("server.host", defaultConfig.Server.Host)
	v.SetDefault("server.port", defaultConfig.Server.Port)
	v.SetDefault("server.read_timeout", defaultConfig.Server.ReadTimeout)
	v.SetDefault("server.write_timeout", defaultConfig.Server.WriteTimeout)
	v.SetDefault("server.tls_enabled", defaultConfig.Server.TLSEnabled)
	
	// AWS
	v.SetDefault("aws.profile", defaultConfig.AWS.Profile)
	v.SetDefault("aws.region", defaultConfig.AWS.Region)
	v.SetDefault("aws.regions", defaultConfig.AWS.Regions)
	v.SetDefault("aws.max_retries", defaultConfig.AWS.MaxRetries)
	v.SetDefault("aws.request_timeout", defaultConfig.AWS.RequestTimeout)
	v.SetDefault("aws.include_services", defaultConfig.AWS.IncludeServices)
	
	// Azure
	v.SetDefault("azure.locations", defaultConfig.Azure.Locations)
	v.SetDefault("azure.include_services", defaultConfig.Azure.IncludeServices)
	
	// GCP
	v.SetDefault("gcp.regions", defaultConfig.GCP.Regions)
	v.SetDefault("gcp.include_services", defaultConfig.GCP.IncludeServices)
	
	// Assessment
	v.SetDefault("assessment.max_concurrency", defaultConfig.Assessment.MaxConcurrency)
	v.SetDefault("assessment.timeout", defaultConfig.Assessment.Timeout)
	v.SetDefault("assessment.retry_attempts", defaultConfig.Assessment.RetryAttempts)
	v.SetDefault("assessment.severity_levels", defaultConfig.Assessment.SeverityLevels)
	v.SetDefault("assessment.compliance_frameworks", defaultConfig.Assessment.ComplianceFrameworks)
	
	// Reporting
	v.SetDefault("reporting.output_directory", defaultConfig.Reporting.OutputDirectory)
	v.SetDefault("reporting.supported_formats", defaultConfig.Reporting.SupportedFormats)
	v.SetDefault("reporting.include_raw", defaultConfig.Reporting.IncludeRaw)
	v.SetDefault("reporting.compress_output", defaultConfig.Reporting.CompressOutput)
	v.SetDefault("reporting.retention_days", defaultConfig.Reporting.Retention)
	v.SetDefault("reporting.templates", defaultConfig.Reporting.Templates)
	
	// Remediation
	v.SetDefault("remediation.dry_run_default", defaultConfig.Remediation.DryRunDefault)
	v.SetDefault("remediation.auto_approve", defaultConfig.Remediation.AutoApprove)
	v.SetDefault("remediation.severity_threshold", defaultConfig.Remediation.SeverityThreshold)
	v.SetDefault("remediation.backup_enabled", defaultConfig.Remediation.BackupEnabled)
	v.SetDefault("remediation.backup_directory", defaultConfig.Remediation.BackupDirectory)
	v.SetDefault("remediation.terraform_binary", defaultConfig.Remediation.TerraformBinary)
	v.SetDefault("remediation.ansible_binary", defaultConfig.Remediation.AnsibleBinary)
}

func validateConfig(config *Config) error {
	// Validate server configuration
	if config.Server.Port < 1 || config.Server.Port > 65535 {
		return fmt.Errorf("invalid server port: %d", config.Server.Port)
	}
	
	// Validate TLS configuration
	if config.Server.TLSEnabled {
		if config.Server.CertFile == "" || config.Server.KeyFile == "" {
			return fmt.Errorf("TLS enabled but cert_file or key_file not specified")
		}
		if _, err := os.Stat(config.Server.CertFile); os.IsNotExist(err) {
			return fmt.Errorf("cert_file does not exist: %s", config.Server.CertFile)
		}
		if _, err := os.Stat(config.Server.KeyFile); os.IsNotExist(err) {
			return fmt.Errorf("key_file does not exist: %s", config.Server.KeyFile)
		}
	}
	
	// Validate severity levels
	validSeverities := map[string]bool{
		"critical": true, "high": true, "medium": true, "low": true, "info": true,
	}
	for _, severity := range config.Assessment.SeverityLevels {
		if !validSeverities[severity] {
			return fmt.Errorf("invalid severity level: %s", severity)
		}
	}
	
	// Validate remediation severity threshold
	if !validSeverities[config.Remediation.SeverityThreshold] {
		return fmt.Errorf("invalid remediation severity threshold: %s", config.Remediation.SeverityThreshold)
	}
	
	return nil
}

func createDirectories(config *Config) error {
	directories := []string{
		config.Reporting.OutputDirectory,
		config.Remediation.BackupDirectory,
		"./logs",
		"./temp",
	}
	
	for _, dir := range directories {
		if dir != "" {
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", dir, err)
			}
		}
	}
	
	return nil
}

func GetConfigPath() string {
	configPaths := []string{
		"./config.yaml",
		"./config/config.yaml",
		filepath.Join(os.Getenv("HOME"), ".cloud-security-auditor", "config.yaml"),
		"/etc/cloud-security-auditor/config.yaml",
	}
	
	for _, path := range configPaths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	
	return ""
}