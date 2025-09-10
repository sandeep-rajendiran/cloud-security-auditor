package gcp

import (
	"context"
	"fmt"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/iam/apiv1/iampb"
	storage "cloud.google.com/go/storage"
	"google.golang.org/api/cloudresourcemanager/v1"
	"google.golang.org/api/option"
	"google.golang.org/api/sqladmin/v1"
	computepb "google.golang.org/genproto/googleapis/cloud/compute/v1"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
)

type Client struct {
	config          *config.GCPConfig
	logger          *logrus.Logger
	projectID       string
	ComputeClient   *compute.InstancesClient
	StorageClient   *storage.Client
	SQLClient       *sqladmin.Service
	ResourceManager *cloudresourcemanager.Service
}

func NewClient(cfg *config.GCPConfig) (*Client, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	if cfg.ProjectID == "" {
		return nil, fmt.Errorf("gcp project ID is required")
	}

	ctx := context.Background()
	var opts []option.ClientOption

	// Use service account file if provided
	if cfg.ServiceAccountFile != "" {
		opts = append(opts, option.WithCredentialsFile(cfg.ServiceAccountFile))
	} else if cfg.ServiceAccountKey != "" {
		opts = append(opts, option.WithCredentialsJSON([]byte(cfg.ServiceAccountKey)))
	}

	client := &Client{
		config:    cfg,
		logger:    logger,
		projectID: cfg.ProjectID,
	}

	// Initialize Compute client
	computeClient, err := compute.NewInstancesRESTClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create compute client: %w", err)
	}
	client.ComputeClient = computeClient

	// Initialize Storage client
	storageClient, err := storage.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create storage client: %w", err)
	}
	client.StorageClient = storageClient

	// Initialize SQL Admin client
	sqlClient, err := sqladmin.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create SQL client: %w", err)
	}
	client.SQLClient = sqlClient

	// Initialize Resource Manager client
	resourceManager, err := cloudresourcemanager.NewService(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create resource manager client: %w", err)
	}
	client.ResourceManager = resourceManager

	return client, nil
}

func (c *Client) GetComputeInstances(ctx context.Context) ([]models.GCPComputeInstance, error) {
	c.logger.Info("Retrieving GCP Compute Instances")

	var instances []models.GCPComputeInstance

	for _, zone := range c.config.Regions {
		// Convert region to zone format (simplified)
		zoneName := zone + "-a" // This is a simplification; in practice, you'd list all zones in the region

		req := &computepb.ListInstancesRequest{
			Project: c.projectID,
			Zone:    zoneName,
		}

		it := c.ComputeClient.List(ctx, req)
		for {
			instance, err := it.Next()
			if err != nil {
				if err.Error() == "no more items in iterator" {
					break
				}
				c.logger.Errorf("Failed to get compute instances in zone %s: %v", zoneName, err)
				break
			}

			gcpInstance := models.GCPComputeInstance{
				ID:      fmt.Sprintf("%d", instance.GetId()),
				Name:    instance.GetName(),
				Zone:    zoneName,
				Project: c.projectID,
				Status:  instance.GetStatus(),
				Labels:  make(map[string]string),
			}

			if instance.MachineType != nil {
				gcpInstance.MachineType = *instance.MachineType
			}

			// Get IP addresses
			if instance.NetworkInterfaces != nil {
				for _, nic := range instance.NetworkInterfaces {
					if nic.NetworkIP != nil {
						gcpInstance.PrivateIP = *nic.NetworkIP
					}
					if nic.AccessConfigs != nil {
						for _, accessConfig := range nic.AccessConfigs {
							if accessConfig.NatIP != nil {
								gcpInstance.PublicIP = *accessConfig.NatIP
							}
						}
					}
				}
			}

			// Get service account
			if instance.ServiceAccounts != nil && len(instance.ServiceAccounts) > 0 {
				gcpInstance.ServiceAccount = instance.ServiceAccounts[0].GetEmail()
			}

			// Get labels
			if instance.Labels != nil {
				for key, value := range instance.Labels {
					gcpInstance.Labels[key] = value
				}
			}

			instances = append(instances, gcpInstance)
		}
	}

	c.logger.Infof("Retrieved %d GCP Compute Instances", len(instances))
	return instances, nil
}

func (c *Client) GetStorageBuckets(ctx context.Context) ([]models.GCPStorageBucket, error) {
	c.logger.Info("Retrieving GCP Storage Buckets")

	var buckets []models.GCPStorageBucket

	it := c.StorageClient.Buckets(ctx, c.projectID)
	for {
		bucketAttrs, err := it.Next()
		if err != nil {
			if err.Error() == "no more items in iterator" {
				break
			}
			c.logger.Errorf("Failed to get storage buckets: %v", err)
			break
		}

		bucket := models.GCPStorageBucket{
			Name:         bucketAttrs.Name,
			Location:     bucketAttrs.Location,
			StorageClass: bucketAttrs.StorageClass,
			CreationTime: bucketAttrs.Created,
			Labels:       make(map[string]string),
		}

		// Check versioning
		if bucketAttrs.VersioningEnabled {
			bucket.Versioning = true
		}

		// Check encryption
		if bucketAttrs.Encryption != nil {
			bucket.Encryption = true
		}

		// Check public access (simplified check)
		// In practice, you'd need to check IAM policies and ACLs
		bucket.PublicAccess = false

		// Get labels
		if bucketAttrs.Labels != nil {
			for key, value := range bucketAttrs.Labels {
				bucket.Labels[key] = value
			}
		}

		buckets = append(buckets, bucket)
	}

	c.logger.Infof("Retrieved %d GCP Storage Buckets", len(buckets))
	return buckets, nil
}

func (c *Client) GetCloudSQLInstances(ctx context.Context) ([]models.GCPCloudSQLInstance, error) {
	c.logger.Info("Retrieving GCP Cloud SQL Instances")

	var instances []models.GCPCloudSQLInstance

	call := c.SQLClient.Instances.List(c.projectID)
	resp, err := call.Do()
	if err != nil {
		return nil, fmt.Errorf("failed to list Cloud SQL instances: %w", err)
	}

	for _, instance := range resp.Items {
		sqlInstance := models.GCPCloudSQLInstance{
			Name:            instance.Name,
			Project:         c.projectID,
			DatabaseVersion: instance.DatabaseVersion,
			State:           instance.State,
			Labels:          make(map[string]string),
		}

		if instance.Region != "" {
			sqlInstance.Region = instance.Region
		}

		if instance.Settings != nil {
			sqlInstance.Tier = instance.Settings.Tier

			// Check backup configuration
			if instance.Settings.BackupConfiguration != nil && instance.Settings.BackupConfiguration.Enabled {
				sqlInstance.BackupEnabled = true
			}

			// Check SSL requirement
			if instance.Settings.IpConfiguration != nil && instance.Settings.IpConfiguration.RequireSsl {
				sqlInstance.SSLRequired = true
			}

			// Check public IP
			if instance.Settings.IpConfiguration != nil && instance.Settings.IpConfiguration.Ipv4Enabled {
				sqlInstance.PublicIP = true
			}
		}

		// Get labels (if available)
		if instance.Settings != nil && instance.Settings.UserLabels != nil {
			for key, value := range instance.Settings.UserLabels {
				sqlInstance.Labels[key] = value
			}
		}

		instances = append(instances, sqlInstance)
	}

	c.logger.Infof("Retrieved %d GCP Cloud SQL Instances", len(instances))
	return instances, nil
}

func (c *Client) GetIAMPolicy(ctx context.Context, resource string) (*models.GCPIAMPolicy, error) {
	c.logger.Infof("Retrieving IAM policy for resource: %s", resource)

	// This is a simplified implementation
	// In practice, you'd use the specific service's IAM client
	req := &iampb.GetIamPolicyRequest{
		Resource: resource,
	}

	// This would require the appropriate IAM client for the specific resource type
	// For now, return a placeholder
	policy := &models.GCPIAMPolicy{
		Resource: resource,
		Bindings: []models.IAMBinding{},
		Version:  1,
	}

	return policy, nil
}

func (c *Client) ValidateCredentials(ctx context.Context) error {
	c.logger.Info("Validating GCP credentials")

	// Try to get project information as a simple validation
	project, err := c.ResourceManager.Projects.Get(c.projectID).Do()
	if err != nil {
		return fmt.Errorf("failed to validate GCP credentials: %w", err)
	}

	c.logger.Infof("GCP credentials validated successfully for project: %s", project.Name)
	return nil
}

func (c *Client) ListAvailableRegions(ctx context.Context) ([]string, error) {
	// This would typically call the Compute API to list regions
	// For now, return the configured regions
	return c.config.Regions, nil
}

func (c *Client) Close() error {
	var errors []error

	if c.ComputeClient != nil {
		if err := c.ComputeClient.Close(); err != nil {
			errors = append(errors, err)
		}
	}

	if c.StorageClient != nil {
		if err := c.StorageClient.Close(); err != nil {
			errors = append(errors, err)
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("errors closing GCP clients: %v", errors)
	}

	return nil
}