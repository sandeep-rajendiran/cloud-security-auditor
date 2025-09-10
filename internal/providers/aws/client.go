package aws

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	appconfig "github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
)

type Client struct {
	config           *appconfig.AWSConfig
	awsConfig        aws.Config
	EC2              *ec2.Client
	S3               *s3.Client
	IAM              *iam.Client
	CloudTrail       *cloudtrail.Client
	CloudFormation   *cloudformation.Client
	RDS              *rds.Client
	GuardDuty        *guardduty.Client
	SecurityHub      *securityhub.Client
	STS              *sts.Client
	logger           *logrus.Logger
}

type ResourceInventory struct {
	EC2Instances        []models.EC2Instance        `json:"ec2_instances"`
	S3Buckets           []models.S3Bucket           `json:"s3_buckets"`
	IAMUsers            []models.IAMUser            `json:"iam_users"`
	IAMRoles            []models.IAMRole            `json:"iam_roles"`
	SecurityGroups      []models.SecurityGroup      `json:"security_groups"`
	RDSInstances        []models.RDSInstance        `json:"rds_instances"`
	CloudTrails         []models.CloudTrail         `json:"cloudtrails"`
	VPCs                []models.VPC                `json:"vpcs"`
	GuardDutyDetectors  []models.GuardDutyDetector  `json:"guardduty_detectors"`
	GuardDutyFindings   []models.GuardDutyFinding   `json:"guardduty_findings"`
	SecurityHubs        []models.SecurityHub        `json:"security_hubs"`
	SecurityHubFindings []models.SecurityHubFinding `json:"security_hub_findings"`
}

func NewClient(cfg *appconfig.AWSConfig) (*Client, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	// Load AWS configuration
	ctx := context.Background()
	awsCfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(cfg.Region),
		config.WithSharedConfigProfile(cfg.Profile),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	// Handle assume role if specified
	if cfg.AssumeRoleARN != "" {
		stsSvc := sts.NewFromConfig(awsCfg)
		provider := stscreds.NewAssumeRoleProvider(stsSvc, cfg.AssumeRoleARN,
			func(aro *stscreds.AssumeRoleOptions) {
				if cfg.ExternalID != "" {
					aro.ExternalID = aws.String(cfg.ExternalID)
				}
				if cfg.SessionName != "" {
					aro.RoleSessionName = cfg.SessionName
				} else {
					aro.RoleSessionName = "cloud-security-auditor"
				}
				aro.Duration = 3600 * time.Second
			})
		awsCfg.Credentials = aws.NewCredentialsCache(provider)
	}

	// Configure retries and timeouts
	awsCfg.RetryMaxAttempts = cfg.MaxRetries
	if cfg.RequestTimeout > 0 {
		awsCfg.HTTPClient = &aws.HTTPClient{
			Timeout: time.Duration(cfg.RequestTimeout) * time.Second,
		}
	}

	client := &Client{
		config:    cfg,
		awsConfig: awsCfg,
		logger:    logger,
	}

	// Initialize service clients
	client.EC2 = ec2.NewFromConfig(awsCfg)
	client.S3 = s3.NewFromConfig(awsCfg)
	client.IAM = iam.NewFromConfig(awsCfg)
	client.CloudTrail = cloudtrail.NewFromConfig(awsCfg)
	client.CloudFormation = cloudformation.NewFromConfig(awsCfg)
	client.RDS = rds.NewFromConfig(awsCfg)
	client.GuardDuty = guardduty.NewFromConfig(awsCfg)
	client.SecurityHub = securityhub.NewFromConfig(awsCfg)
	client.STS = sts.NewFromConfig(awsCfg)

	// Validate credentials
	if err := client.validateCredentials(ctx); err != nil {
		return nil, fmt.Errorf("failed to validate AWS credentials: %w", err)
	}

	return client, nil
}

func (c *Client) validateCredentials(ctx context.Context) error {
	_, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return fmt.Errorf("invalid AWS credentials: %w", err)
	}
	return nil
}

func (c *Client) GetAccountID(ctx context.Context) (string, error) {
	result, err := c.STS.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}
	return aws.ToString(result.Account), nil
}

func (c *Client) ListRegions(ctx context.Context) ([]string, error) {
	result, err := c.EC2.DescribeRegions(ctx, &ec2.DescribeRegionsInput{})
	if err != nil {
		return nil, err
	}

	var regions []string
	for _, region := range result.Regions {
		regions = append(regions, aws.ToString(region.RegionName))
	}
	return regions, nil
}

func (c *Client) GetResourceInventory(ctx context.Context, regions []string) (*ResourceInventory, error) {
	c.logger.Info("Starting AWS resource inventory collection")
	
	inventory := &ResourceInventory{}
	
	for _, region := range regions {
		c.logger.Infof("Collecting resources from region: %s", region)
		
		// Create regional clients
		regionalConfig := c.awsConfig.Copy()
		regionalConfig.Region = region
		
		ec2Client := ec2.NewFromConfig(regionalConfig)
		s3Client := s3.NewFromConfig(regionalConfig)
		rdsClient := rds.NewFromConfig(regionalConfig)
		cloudTrailClient := cloudtrail.NewFromConfig(regionalConfig)
		guardDutyClient := guardduty.NewFromConfig(regionalConfig)
		securityHubClient := securityhub.NewFromConfig(regionalConfig)
		
		// Collect EC2 instances
		instances, err := c.getEC2Instances(ctx, ec2Client, region)
		if err != nil {
			c.logger.Errorf("Failed to get EC2 instances in %s: %v", region, err)
		} else {
			inventory.EC2Instances = append(inventory.EC2Instances, instances...)
		}
		
		// Collect Security Groups
		securityGroups, err := c.getSecurityGroups(ctx, ec2Client, region)
		if err != nil {
			c.logger.Errorf("Failed to get security groups in %s: %v", region, err)
		} else {
			inventory.SecurityGroups = append(inventory.SecurityGroups, securityGroups...)
		}
		
		// Collect VPCs
		vpcs, err := c.getVPCs(ctx, ec2Client, region)
		if err != nil {
			c.logger.Errorf("Failed to get VPCs in %s: %v", region, err)
		} else {
			inventory.VPCs = append(inventory.VPCs, vpcs...)
		}
		
		// Collect RDS instances
		rdsInstances, err := c.getRDSInstances(ctx, rdsClient, region)
		if err != nil {
			c.logger.Errorf("Failed to get RDS instances in %s: %v", region, err)
		} else {
			inventory.RDSInstances = append(inventory.RDSInstances, rdsInstances...)
		}
		
		// Collect CloudTrail (global service, collect only once)
		if region == c.config.Region {
			cloudTrails, err := c.getCloudTrails(ctx, cloudTrailClient, region)
			if err != nil {
				c.logger.Errorf("Failed to get CloudTrails: %v", err)
			} else {
				inventory.CloudTrails = cloudTrails
			}
		}
		
		// Collect GuardDuty detectors
		guardDutyDetectors, err := c.getGuardDutyDetectors(ctx, guardDutyClient, region)
		if err != nil {
			c.logger.Errorf("Failed to get GuardDuty detectors in %s: %v", region, err)
		} else {
			inventory.GuardDutyDetectors = append(inventory.GuardDutyDetectors, guardDutyDetectors...)
			
			// Collect GuardDuty findings for active detectors
			for _, detector := range guardDutyDetectors {
				if detector.Status == "ENABLED" {
					findings, err := c.getGuardDutyFindings(ctx, guardDutyClient, detector.DetectorID, region)
					if err != nil {
						c.logger.Errorf("Failed to get GuardDuty findings for detector %s in %s: %v", detector.DetectorID, region, err)
					} else {
						inventory.GuardDutyFindings = append(inventory.GuardDutyFindings, findings...)
					}
				}
			}
		}
		
		// Collect Security Hub data
		securityHubs, err := c.getSecurityHubs(ctx, securityHubClient, region)
		if err != nil {
			c.logger.Errorf("Failed to get Security Hub in %s: %v", region, err)
		} else {
			inventory.SecurityHubs = append(inventory.SecurityHubs, securityHubs...)
			
			// Collect Security Hub findings if hub is active
			if len(securityHubs) > 0 {
				findings, err := c.getSecurityHubFindings(ctx, securityHubClient, region)
				if err != nil {
					c.logger.Errorf("Failed to get Security Hub findings in %s: %v", region, err)
				} else {
					inventory.SecurityHubFindings = append(inventory.SecurityHubFindings, findings...)
				}
			}
		}
		
		// S3 buckets (global service, collect only once)
		if region == c.config.Region {
			buckets, err := c.getS3Buckets(ctx, s3Client)
			if err != nil {
				c.logger.Errorf("Failed to get S3 buckets: %v", err)
			} else {
				inventory.S3Buckets = buckets
			}
		}
	}
	
	// Collect IAM resources (global service)
	iamUsers, err := c.getIAMUsers(ctx)
	if err != nil {
		c.logger.Errorf("Failed to get IAM users: %v", err)
	} else {
		inventory.IAMUsers = iamUsers
	}
	
	iamRoles, err := c.getIAMRoles(ctx)
	if err != nil {
		c.logger.Errorf("Failed to get IAM roles: %v", err)
	} else {
		inventory.IAMRoles = iamRoles
	}
	
	c.logger.Infof("Resource inventory collection completed: %d instances, %d buckets, %d users, %d roles, %d guardduty detectors, %d guardduty findings, %d security hubs, %d security hub findings",
		len(inventory.EC2Instances), len(inventory.S3Buckets), len(inventory.IAMUsers), len(inventory.IAMRoles),
		len(inventory.GuardDutyDetectors), len(inventory.GuardDutyFindings), len(inventory.SecurityHubs), len(inventory.SecurityHubFindings))
	
	return inventory, nil
}

func (c *Client) getEC2Instances(ctx context.Context, ec2Client *ec2.Client, region string) ([]models.EC2Instance, error) {
	result, err := ec2Client.DescribeInstances(ctx, &ec2.DescribeInstancesInput{})
	if err != nil {
		return nil, err
	}

	var instances []models.EC2Instance
	for _, reservation := range result.Reservations {
		for _, instance := range reservation.Instances {
			inst := models.EC2Instance{
				InstanceID:       aws.ToString(instance.InstanceId),
				InstanceType:     string(instance.InstanceType),
				State:            string(instance.State.Name),
				Region:           region,
				AvailabilityZone: aws.ToString(instance.Placement.AvailabilityZone),
				VpcID:            aws.ToString(instance.VpcId),
				SubnetID:         aws.ToString(instance.SubnetId),
				SecurityGroups:   []string{},
				Tags:             make(map[string]string),
			}

			// Process security groups
			for _, sg := range instance.SecurityGroups {
				inst.SecurityGroups = append(inst.SecurityGroups, aws.ToString(sg.GroupId))
			}

			// Process tags
			for _, tag := range instance.Tags {
				inst.Tags[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
			}

			// Get additional details
			if instance.LaunchTime != nil {
				inst.LaunchTime = *instance.LaunchTime
			}
			if instance.PublicIpAddress != nil {
				inst.PublicIP = aws.ToString(instance.PublicIpAddress)
			}
			if instance.PrivateIpAddress != nil {
				inst.PrivateIP = aws.ToString(instance.PrivateIpAddress)
			}

			instances = append(instances, inst)
		}
	}

	return instances, nil
}

func (c *Client) getS3Buckets(ctx context.Context, s3Client *s3.Client) ([]models.S3Bucket, error) {
	result, err := s3Client.ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		return nil, err
	}

	var buckets []models.S3Bucket
	for _, bucket := range result.Buckets {
		s3Bucket := models.S3Bucket{
			Name:         aws.ToString(bucket.Name),
			CreationDate: *bucket.CreationDate,
		}

		// Get bucket location
		locationResult, err := s3Client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{
			Bucket: bucket.Name,
		})
		if err == nil {
			s3Bucket.Region = string(locationResult.LocationConstraint)
			if s3Bucket.Region == "" {
				s3Bucket.Region = "us-east-1" // Default region
			}
		}

		// Get bucket encryption
		encryptionResult, err := s3Client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{
			Bucket: bucket.Name,
		})
		if err == nil && len(encryptionResult.ServerSideEncryptionConfiguration.Rules) > 0 {
			s3Bucket.Encrypted = true
		}

		// Get bucket versioning
		versioningResult, err := s3Client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{
			Bucket: bucket.Name,
		})
		if err == nil {
			s3Bucket.Versioning = string(versioningResult.Status)
		}

		// Get bucket public access block
		publicAccessResult, err := s3Client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{
			Bucket: bucket.Name,
		})
		if err == nil && publicAccessResult.PublicAccessBlockConfiguration != nil {
			config := publicAccessResult.PublicAccessBlockConfiguration
			s3Bucket.PublicRead = !aws.ToBool(config.BlockPublicAcls)
			s3Bucket.PublicWrite = !aws.ToBool(config.BlockPublicPolicy)
		}

		buckets = append(buckets, s3Bucket)
	}

	return buckets, nil
}

func (c *Client) getIAMUsers(ctx context.Context) ([]models.IAMUser, error) {
	result, err := c.IAM.ListUsers(ctx, &iam.ListUsersInput{})
	if err != nil {
		return nil, err
	}

	var users []models.IAMUser
	for _, user := range result.Users {
		iamUser := models.IAMUser{
			UserName:     aws.ToString(user.UserName),
			UserID:       aws.ToString(user.UserId),
			ARN:          aws.ToString(user.Arn),
			CreateDate:   *user.CreateDate,
			Policies:     []string{},
			Groups:       []string{},
			AccessKeys:   []models.AccessKey{},
		}

		// Get user policies
		policiesResult, err := c.IAM.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{
			UserName: user.UserName,
		})
		if err == nil {
			for _, policy := range policiesResult.AttachedPolicies {
				iamUser.Policies = append(iamUser.Policies, aws.ToString(policy.PolicyArn))
			}
		}

		// Get user groups
		groupsResult, err := c.IAM.GetGroupsForUser(ctx, &iam.GetGroupsForUserInput{
			UserName: user.UserName,
		})
		if err == nil {
			for _, group := range groupsResult.Groups {
				iamUser.Groups = append(iamUser.Groups, aws.ToString(group.GroupName))
			}
		}

		// Get access keys
		keysResult, err := c.IAM.ListAccessKeys(ctx, &iam.ListAccessKeysInput{
			UserName: user.UserName,
		})
		if err == nil {
			for _, key := range keysResult.AccessKeyMetadata {
				accessKey := models.AccessKey{
					AccessKeyID: aws.ToString(key.AccessKeyId),
					Status:      string(key.Status),
					CreateDate:  *key.CreateDate,
				}
				iamUser.AccessKeys = append(iamUser.AccessKeys, accessKey)
			}
		}

		users = append(users, iamUser)
	}

	return users, nil
}

func (c *Client) getIAMRoles(ctx context.Context) ([]models.IAMRole, error) {
	result, err := c.IAM.ListRoles(ctx, &iam.ListRolesInput{})
	if err != nil {
		return nil, err
	}

	var roles []models.IAMRole
	for _, role := range result.Roles {
		iamRole := models.IAMRole{
			RoleName:   aws.ToString(role.RoleName),
			RoleID:     aws.ToString(role.RoleId),
			ARN:        aws.ToString(role.Arn),
			CreateDate: *role.CreateDate,
			Policies:   []string{},
		}

		// Get role policies
		policiesResult, err := c.IAM.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{
			RoleName: role.RoleName,
		})
		if err == nil {
			for _, policy := range policiesResult.AttachedPolicies {
				iamRole.Policies = append(iamRole.Policies, aws.ToString(policy.PolicyArn))
			}
		}

		roles = append(roles, iamRole)
	}

	return roles, nil
}

func (c *Client) getSecurityGroups(ctx context.Context, ec2Client *ec2.Client, region string) ([]models.SecurityGroup, error) {
	result, err := ec2Client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{})
	if err != nil {
		return nil, err
	}

	var securityGroups []models.SecurityGroup
	for _, sg := range result.SecurityGroups {
		secGroup := models.SecurityGroup{
			GroupID:     aws.ToString(sg.GroupId),
			GroupName:   aws.ToString(sg.GroupName),
			Description: aws.ToString(sg.Description),
			VpcID:       aws.ToString(sg.VpcId),
			Region:      region,
			InboundRules:  []models.SecurityRule{},
			OutboundRules: []models.SecurityRule{},
		}

		// Process inbound rules
		for _, rule := range sg.IpPermissions {
			secRule := models.SecurityRule{
				Protocol: aws.ToString(rule.IpProtocol),
				FromPort: aws.ToInt32(rule.FromPort),
				ToPort:   aws.ToInt32(rule.ToPort),
			}

			for _, ipRange := range rule.IpRanges {
				secRule.Source = append(secRule.Source, aws.ToString(ipRange.CidrIp))
			}

			secGroup.InboundRules = append(secGroup.InboundRules, secRule)
		}

		// Process outbound rules
		for _, rule := range sg.IpPermissionsEgress {
			secRule := models.SecurityRule{
				Protocol: aws.ToString(rule.IpProtocol),
				FromPort: aws.ToInt32(rule.FromPort),
				ToPort:   aws.ToInt32(rule.ToPort),
			}

			for _, ipRange := range rule.IpRanges {
				secRule.Source = append(secRule.Source, aws.ToString(ipRange.CidrIp))
			}

			secGroup.OutboundRules = append(secGroup.OutboundRules, secRule)
		}

		securityGroups = append(securityGroups, secGroup)
	}

	return securityGroups, nil
}

func (c *Client) getVPCs(ctx context.Context, ec2Client *ec2.Client, region string) ([]models.VPC, error) {
	result, err := ec2Client.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{})
	if err != nil {
		return nil, err
	}

	var vpcs []models.VPC
	for _, vpc := range result.Vpcs {
		vpcModel := models.VPC{
			VpcID:      aws.ToString(vpc.VpcId),
			CidrBlock:  aws.ToString(vpc.CidrBlock),
			State:      string(vpc.State),
			Region:     region,
			IsDefault:  aws.ToBool(vpc.IsDefault),
			Tags:       make(map[string]string),
		}

		// Process tags
		for _, tag := range vpc.Tags {
			vpcModel.Tags[aws.ToString(tag.Key)] = aws.ToString(tag.Value)
		}

		vpcs = append(vpcs, vpcModel)
	}

	return vpcs, nil
}

func (c *Client) getRDSInstances(ctx context.Context, rdsClient *rds.Client, region string) ([]models.RDSInstance, error) {
	result, err := rdsClient.DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{})
	if err != nil {
		return nil, err
	}

	var instances []models.RDSInstance
	for _, instance := range result.DBInstances {
		rdsInstance := models.RDSInstance{
			DBInstanceIdentifier: aws.ToString(instance.DBInstanceIdentifier),
			DBInstanceClass:      aws.ToString(instance.DBInstanceClass),
			Engine:               aws.ToString(instance.Engine),
			EngineVersion:        aws.ToString(instance.EngineVersion),
			DBInstanceStatus:     aws.ToString(instance.DBInstanceStatus),
			Region:               region,
			MultiAZ:              aws.ToBool(instance.MultiAZ),
			PubliclyAccessible:   aws.ToBool(instance.PubliclyAccessible),
			StorageEncrypted:     aws.ToBool(instance.StorageEncrypted),
		}

		if instance.InstanceCreateTime != nil {
			rdsInstance.InstanceCreateTime = *instance.InstanceCreateTime
		}

		instances = append(instances, rdsInstance)
	}

	return instances, nil
}

func (c *Client) getCloudTrails(ctx context.Context, cloudTrailClient *cloudtrail.Client, region string) ([]models.CloudTrail, error) {
	result, err := cloudTrailClient.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{})
	if err != nil {
		return nil, err
	}

	var trails []models.CloudTrail
	for _, trail := range result.TrailList {
		cloudTrail := models.CloudTrail{
			Name:                aws.ToString(trail.Name),
			S3BucketName:        aws.ToString(trail.S3BucketName),
			S3KeyPrefix:         aws.ToString(trail.S3KeyPrefix),
			IncludeGlobalEvents: aws.ToBool(trail.IncludeGlobalServiceEvents),
			IsMultiRegionTrail:  aws.ToBool(trail.IsMultiRegionTrail),
			IsLogging:           false,
		}

		// Get trail status
		statusResult, err := cloudTrailClient.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{
			Name: trail.Name,
		})
		if err == nil {
			cloudTrail.IsLogging = aws.ToBool(statusResult.IsLogging)
		}

		trails = append(trails, cloudTrail)
	}

	return trails, nil
}

func (c *Client) getGuardDutyDetectors(ctx context.Context, guardDutyClient *guardduty.Client, region string) ([]models.GuardDutyDetector, error) {
	result, err := guardDutyClient.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
	if err != nil {
		return nil, err
	}

	var detectors []models.GuardDutyDetector
	for _, detectorID := range result.DetectorIds {
		detailResult, err := guardDutyClient.GetDetector(ctx, &guardduty.GetDetectorInput{
			DetectorId: aws.String(detectorID),
		})
		if err != nil {
			c.logger.Errorf("Failed to get detector details for %s: %v", detectorID, err)
			continue
		}

		detector := models.GuardDutyDetector{
			DetectorID:    detectorID,
			Status:        string(detailResult.Status),
			ServiceRole:   aws.ToString(detailResult.ServiceRole),
			CreatedAt:     *detailResult.CreatedAt,
			UpdatedAt:     *detailResult.UpdatedAt,
			Region:        region,
			FindingFormat: string(detailResult.FindingPublishingFrequency),
			Tags:          detailResult.Tags,
		}

		detectors = append(detectors, detector)
	}

	return detectors, nil
}

func (c *Client) getGuardDutyFindings(ctx context.Context, guardDutyClient *guardduty.Client, detectorID, region string) ([]models.GuardDutyFinding, error) {
	listResult, err := guardDutyClient.ListFindings(ctx, &guardduty.ListFindingsInput{
		DetectorId: aws.String(detectorID),
		FindingCriteria: &guardduty.FindingCriteria{
			Criterion: map[string]guardduty.Condition{
				"updatedAt": {
					Gte: aws.Int64(time.Now().AddDate(0, 0, -30).Unix() * 1000), // Last 30 days
				},
			},
		},
		MaxResults: aws.Int32(50), // Limit to avoid overwhelming API
	})
	if err != nil {
		return nil, err
	}

	if len(listResult.FindingIds) == 0 {
		return []models.GuardDutyFinding{}, nil
	}

	// Get finding details
	detailResult, err := guardDutyClient.GetFindings(ctx, &guardduty.GetFindingsInput{
		DetectorId: aws.String(detectorID),
		FindingIds: listResult.FindingIds,
	})
	if err != nil {
		return nil, err
	}

	var findings []models.GuardDutyFinding
	for _, finding := range detailResult.Findings {
		gdFinding := models.GuardDutyFinding{
			ID:          aws.ToString(finding.Id),
			ARN:         aws.ToString(finding.Arn),
			Type:        aws.ToString(finding.Type),
			Region:      aws.ToString(finding.Region),
			Partition:   aws.ToString(finding.Partition),
			CreatedAt:   *finding.CreatedAt,
			UpdatedAt:   *finding.UpdatedAt,
			Severity:    aws.ToFloat64(finding.Severity),
			Confidence:  aws.ToFloat64(finding.Confidence),
			Title:       aws.ToString(finding.Title),
			Description: aws.ToString(finding.Description),
			SchemaVersion: aws.ToString(finding.SchemaVersion),
		}

		// Convert Service details
		if finding.Service != nil {
			gdFinding.Service = models.GuardDutyService{
				Archived:       aws.ToBool(finding.Service.Archived),
				Count:          aws.ToInt32(finding.Service.Count),
				DetectorID:     aws.ToString(finding.Service.DetectorId),
				EventFirstSeen: *finding.Service.EventFirstSeen,
				EventLastSeen:  *finding.Service.EventLastSeen,
				ResourceRole:   aws.ToString(finding.Service.ResourceRole),
				ServiceName:    aws.ToString(finding.Service.ServiceName),
			}

			// Convert Action details
			if finding.Service.Action != nil {
				gdFinding.Service.Action = models.GuardDutyAction{
					ActionType: aws.ToString(finding.Service.Action.ActionType),
				}

				// Convert specific action types
				if finding.Service.Action.AwsApiCallAction != nil {
					gdFinding.Service.Action.AwsApiCallAction = &models.GuardDutyAPICallAction{
						API:         aws.ToString(finding.Service.Action.AwsApiCallAction.Api),
						CallerType:  aws.ToString(finding.Service.Action.AwsApiCallAction.CallerType),
						ServiceName: aws.ToString(finding.Service.Action.AwsApiCallAction.ServiceName),
					}

					if finding.Service.Action.AwsApiCallAction.DomainDetails != nil {
						gdFinding.Service.Action.AwsApiCallAction.DomainDetails = models.GuardDutyDomainDetails{
							Domain: aws.ToString(finding.Service.Action.AwsApiCallAction.DomainDetails.Domain),
						}
					}

					if finding.Service.Action.AwsApiCallAction.RemoteIpDetails != nil {
						ip := finding.Service.Action.AwsApiCallAction.RemoteIpDetails
						gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails = models.GuardDutyRemoteIPDetails{
							IPAddressV4: aws.ToString(ip.IpAddressV4),
							IPAddressV6: aws.ToString(ip.IpAddressV6),
							ISP:         aws.ToString(ip.Isp),
						}

						if ip.City != nil {
							gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.City = models.GuardDutyCity{
								CityName: aws.ToString(ip.City.CityName),
							}
						}

						if ip.Country != nil {
							gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.Country = models.GuardDutyCountry{
								CountryCode: aws.ToString(ip.Country.CountryCode),
								CountryName: aws.ToString(ip.Country.CountryName),
							}
						}

						if ip.GeoLocation != nil {
							gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.GeoLocation = models.GuardDutyGeoLocation{
								Lat: aws.ToFloat64(ip.GeoLocation.Lat),
								Lon: aws.ToFloat64(ip.GeoLocation.Lon),
							}
						}

						if ip.Organization != nil {
							gdFinding.Service.Action.AwsApiCallAction.RemoteIpDetails.Organization = models.GuardDutyOrganization{
								ASN:    aws.ToString(ip.Organization.Asn),
								ASNOrg: aws.ToString(ip.Organization.AsnOrg),
								ISP:    aws.ToString(ip.Organization.Isp),
								Org:    aws.ToString(ip.Organization.Org),
							}
						}
					}

					if finding.Service.Action.AwsApiCallAction.RemoteAccountDetails != nil {
						gdFinding.Service.Action.AwsApiCallAction.RemoteAccountDetails = models.GuardDutyRemoteAccountDetails{
							AccountID:  aws.ToString(finding.Service.Action.AwsApiCallAction.RemoteAccountDetails.AccountId),
							Affiliated: aws.ToBool(finding.Service.Action.AwsApiCallAction.RemoteAccountDetails.Affiliated),
						}
					}
				}

				if finding.Service.Action.DnsRequestAction != nil {
					gdFinding.Service.Action.DNSRequestAction = &models.GuardDutyDNSAction{
						Domain:   aws.ToString(finding.Service.Action.DnsRequestAction.Domain),
						Protocol: aws.ToString(finding.Service.Action.DnsRequestAction.Protocol),
						Blocked:  aws.ToBool(finding.Service.Action.DnsRequestAction.Blocked),
					}
				}

				if finding.Service.Action.NetworkConnectionAction != nil {
					gdFinding.Service.Action.NetworkConnectionAction = &models.GuardDutyNetworkAction{
						ConnectionDirection: aws.ToString(finding.Service.Action.NetworkConnectionAction.ConnectionDirection),
						Protocol:           aws.ToString(finding.Service.Action.NetworkConnectionAction.Protocol),
						Blocked:            aws.ToBool(finding.Service.Action.NetworkConnectionAction.Blocked),
					}

					if finding.Service.Action.NetworkConnectionAction.LocalPortDetails != nil {
						gdFinding.Service.Action.NetworkConnectionAction.LocalPortDetails = models.GuardDutyPortDetails{
							Port:     aws.ToInt32(finding.Service.Action.NetworkConnectionAction.LocalPortDetails.Port),
							PortName: aws.ToString(finding.Service.Action.NetworkConnectionAction.LocalPortDetails.PortName),
						}
					}

					if finding.Service.Action.NetworkConnectionAction.RemotePortDetails != nil {
						gdFinding.Service.Action.NetworkConnectionAction.RemotePortDetails = models.GuardDutyPortDetails{
							Port:     aws.ToInt32(finding.Service.Action.NetworkConnectionAction.RemotePortDetails.Port),
							PortName: aws.ToString(finding.Service.Action.NetworkConnectionAction.RemotePortDetails.PortName),
						}
					}
				}
			}

			// Convert Evidence details
			if finding.Service.Evidence != nil {
				gdFinding.Service.Evidence = models.GuardDutyEvidence{}
				for _, threat := range finding.Service.Evidence.ThreatIntelligenceDetails {
					gdFinding.Service.Evidence.ThreatIntelligenceDetails = append(
						gdFinding.Service.Evidence.ThreatIntelligenceDetails,
						models.GuardDutyThreatIntelDetails{
							ThreatListName: aws.ToString(threat.ThreatListName),
							ThreatNames:    threat.ThreatNames,
						},
					)
				}
			}
		}

		// Convert Resource details
		if finding.Resource != nil {
			gdFinding.Resource = models.GuardDutyResource{
				ResourceType: aws.ToString(finding.Resource.ResourceType),
			}

			if finding.Resource.AccessKeyDetails != nil {
				gdFinding.Resource.AccessKeyDetails = &models.GuardDutyAccessKeyDetails{
					AccessKeyID: aws.ToString(finding.Resource.AccessKeyDetails.AccessKeyId),
					PrincipalID: aws.ToString(finding.Resource.AccessKeyDetails.PrincipalId),
					UserName:    aws.ToString(finding.Resource.AccessKeyDetails.UserName),
					UserType:    aws.ToString(finding.Resource.AccessKeyDetails.UserType),
				}
			}

			if finding.Resource.InstanceDetails != nil {
				inst := finding.Resource.InstanceDetails
				gdFinding.Resource.InstanceDetails = &models.GuardDutyInstanceDetails{
					AvailabilityZone: aws.ToString(inst.AvailabilityZone),
					ImageDescription: aws.ToString(inst.ImageDescription),
					ImageID:          aws.ToString(inst.ImageId),
					InstanceID:       aws.ToString(inst.InstanceId),
					InstanceState:    aws.ToString(inst.InstanceState),
					InstanceType:     aws.ToString(inst.InstanceType),
					OutpostArn:       aws.ToString(inst.OutpostArn),
					Platform:         aws.ToString(inst.Platform),
				}

				if inst.IamInstanceProfile != nil {
					gdFinding.Resource.InstanceDetails.IamInstanceProfile = models.GuardDutyIAMInstanceProfile{
						ARN: aws.ToString(inst.IamInstanceProfile.Arn),
						ID:  aws.ToString(inst.IamInstanceProfile.Id),
					}
				}

				if inst.LaunchTime != nil {
					gdFinding.Resource.InstanceDetails.LaunchTime = *inst.LaunchTime
				}

				// Convert tags
				for _, tag := range inst.Tags {
					gdFinding.Resource.InstanceDetails.Tags = append(
						gdFinding.Resource.InstanceDetails.Tags,
						models.GuardDutyTag{
							Key:   aws.ToString(tag.Key),
							Value: aws.ToString(tag.Value),
						},
					)
				}

				// Convert network interfaces
				for _, ni := range inst.NetworkInterfaces {
					gdNI := models.GuardDutyNetworkInterface{
						NetworkInterfaceID: aws.ToString(ni.NetworkInterfaceId),
						PrivateDNSName:     aws.ToString(ni.PrivateDnsName),
						PrivateIPAddress:   aws.ToString(ni.PrivateIpAddress),
						PublicDNSName:      aws.ToString(ni.PublicDnsName),
						PublicIP:           aws.ToString(ni.PublicIp),
						SubnetID:           aws.ToString(ni.SubnetId),
						VpcID:              aws.ToString(ni.VpcId),
					}

					for _, sg := range ni.SecurityGroups {
						gdNI.SecurityGroups = append(gdNI.SecurityGroups, models.GuardDutySecurityGroup{
							GroupID:   aws.ToString(sg.GroupId),
							GroupName: aws.ToString(sg.GroupName),
						})
					}

					gdFinding.Resource.InstanceDetails.NetworkInterfaces = append(
						gdFinding.Resource.InstanceDetails.NetworkInterfaces, gdNI)
				}
			}

			// Convert S3 bucket details
			for _, bucket := range finding.Resource.S3BucketDetails {
				gdBucket := models.GuardDutyS3BucketDetails{
					ARN:               aws.ToString(bucket.Arn),
					Name:              aws.ToString(bucket.Name),
					Type:              aws.ToString(bucket.Type),
					PublicReadAccess:  aws.ToBool(bucket.PublicReadAccess),
					PublicWriteAccess: aws.ToBool(bucket.PublicWriteAccess),
				}

				if bucket.CreatedAt != nil {
					gdBucket.CreatedAt = *bucket.CreatedAt
				}

				if bucket.Owner != nil {
					gdBucket.Owner = models.GuardDutyOwner{
						ID: aws.ToString(bucket.Owner.Id),
					}
				}

				for _, tag := range bucket.Tags {
					gdBucket.Tags = append(gdBucket.Tags, models.GuardDutyTag{
						Key:   aws.ToString(tag.Key),
						Value: aws.ToString(tag.Value),
					})
				}

				if bucket.DefaultServerSideEncryption != nil {
					gdBucket.DefaultServerSideEncryption = models.GuardDutyEncryption{
						EncryptionType:  aws.ToString(bucket.DefaultServerSideEncryption.EncryptionType),
						KMSMasterKeyARN: aws.ToString(bucket.DefaultServerSideEncryption.KmsMasterKeyArn),
					}
				}

				gdFinding.Resource.S3BucketDetails = append(gdFinding.Resource.S3BucketDetails, gdBucket)
			}
		}

		findings = append(findings, gdFinding)
	}

	return findings, nil
}

func (c *Client) getSecurityHubs(ctx context.Context, securityHubClient *securityhub.Client, region string) ([]models.SecurityHub, error) {
	result, err := securityHubClient.DescribeHub(ctx, &securityhub.DescribeHubInput{})
	if err != nil {
		// Security Hub might not be enabled
		return []models.SecurityHub{}, nil
	}

	hub := models.SecurityHub{
		HubARN:                  aws.ToString(result.HubArn),
		SubscribedAt:            *result.SubscribedAt,
		AutoEnableControls:      aws.ToBool(result.AutoEnableControls),
		ControlFindingGenerator: aws.ToString(result.ControlFindingGenerator),
		Tags:                    result.Tags,
	}

	return []models.SecurityHub{hub}, nil
}

func (c *Client) getSecurityHubFindings(ctx context.Context, securityHubClient *securityhub.Client, region string) ([]models.SecurityHubFinding, error) {
	result, err := securityHubClient.GetFindings(ctx, &securityhub.GetFindingsInput{
		Filters: &securityhub.AwsSecurityFindingFilters{
			RecordState: []securityhub.StringFilter{
				{
					Value:      aws.String("ACTIVE"),
					Comparison: securityhub.StringFilterComparisonEquals,
				},
			},
			UpdatedAt: []securityhub.DateFilter{
				{
					Start: aws.Time(time.Now().AddDate(0, 0, -30)), // Last 30 days
				},
			},
		},
		MaxResults: aws.Int32(100), // Limit to avoid overwhelming API
	})
	if err != nil {
		return nil, err
	}

	var findings []models.SecurityHubFinding
	for _, finding := range result.Findings {
		shFinding := models.SecurityHubFinding{
			SchemaVersion:     aws.ToString(finding.SchemaVersion),
			ID:                aws.ToString(finding.Id),
			ProductARN:        aws.ToString(finding.ProductArn),
			ProductName:       aws.ToString(finding.ProductName),
			CompanyName:       aws.ToString(finding.CompanyName),
			Region:            aws.ToString(finding.Region),
			GeneratorID:       aws.ToString(finding.GeneratorId),
			AWSACCOUNTID:      aws.ToString(finding.AwsAccountId),
			Types:             finding.Types,
			FirstObservedAt:   *finding.FirstObservedAt,
			LastObservedAt:    *finding.LastObservedAt,
			CreatedAt:         *finding.CreatedAt,
			UpdatedAt:         *finding.UpdatedAt,
			Confidence:        aws.ToInt32(finding.Confidence),
			Criticality:       aws.ToInt32(finding.Criticality),
			Title:             aws.ToString(finding.Title),
			Description:       aws.ToString(finding.Description),
			SourceURL:         aws.ToString(finding.SourceUrl),
			ProductFields:     finding.ProductFields,
			UserDefinedFields: finding.UserDefinedFields,
			VerificationState: string(finding.VerificationState),
			WorkflowState:     string(finding.WorkflowState),
			RecordState:       string(finding.RecordState),
		}

		// Convert Severity
		if finding.Severity != nil {
			shFinding.Severity = models.SecurityHubSeverity{
				Product:    aws.ToFloat64(finding.Severity.Product),
				Label:      string(finding.Severity.Label),
				Normalized: aws.ToInt32(finding.Severity.Normalized),
				Original:   aws.ToString(finding.Severity.Original),
			}
		}

		// Convert Remediation
		if finding.Remediation != nil && finding.Remediation.Recommendation != nil {
			shFinding.Remediation = models.SecurityHubRemediation{
				Recommendation: models.SecurityHubRecommendation{
					Text: aws.ToString(finding.Remediation.Recommendation.Text),
					URL:  aws.ToString(finding.Remediation.Recommendation.Url),
				},
			}
		}

		// Convert Compliance
		if finding.Compliance != nil {
			shFinding.Compliance = models.SecurityHubCompliance{
				Status:              string(finding.Compliance.Status),
				RelatedRequirements: finding.Compliance.RelatedRequirements,
			}

			for _, reason := range finding.Compliance.StatusReasons {
				shFinding.Compliance.StatusReasons = append(
					shFinding.Compliance.StatusReasons,
					models.SecurityHubStatusReason{
						ReasonCode:  aws.ToString(reason.ReasonCode),
						Description: aws.ToString(reason.Description),
					},
				)
			}

			for _, standard := range finding.Compliance.AssociatedStandards {
				shFinding.Compliance.AssociatedStandards = append(
					shFinding.Compliance.AssociatedStandards,
					models.SecurityHubAssociatedStandard{
						StandardsID: aws.ToString(standard.StandardsId),
					},
				)
			}
		}

		// Convert Workflow
		if finding.Workflow != nil {
			shFinding.Workflow = models.SecurityHubWorkflow{
				Status: string(finding.Workflow.Status),
			}
		}

		// Convert Resources
		for _, resource := range finding.Resources {
			shResource := models.SecurityHubResource{
				Type:         aws.ToString(resource.Type),
				ID:           aws.ToString(resource.Id),
				Partition:    aws.ToString(resource.Partition),
				Region:       aws.ToString(resource.Region),
				ResourceRole: aws.ToString(resource.ResourceRole),
				Tags:         resource.Tags,
			}

			shFinding.Resources = append(shFinding.Resources, shResource)
		}

		// Convert RelatedFindings
		for _, related := range finding.RelatedFindings {
			shFinding.RelatedFindings = append(
				shFinding.RelatedFindings,
				models.SecurityHubRelatedFinding{
					ProductARN: aws.ToString(related.ProductArn),
					ID:         aws.ToString(related.Id),
				},
			)
		}

		// Convert Note
		if finding.Note != nil {
			shFinding.Note = models.SecurityHubNote{
				Text:      aws.ToString(finding.Note.Text),
				UpdatedBy: aws.ToString(finding.Note.UpdatedBy),
				UpdatedAt: *finding.Note.UpdatedAt,
			}
		}

		findings = append(findings, shFinding)
	}

	return findings, nil
}