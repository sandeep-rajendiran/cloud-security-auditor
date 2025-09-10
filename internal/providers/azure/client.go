package azure

import (
	"context"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/profiles/latest/compute/mgmt/compute"
	"github.com/Azure/azure-sdk-for-go/profiles/latest/storage/mgmt/storage"
	"github.com/Azure/azure-sdk-for-go/profiles/latest/keyvault/mgmt/keyvault"
	"github.com/Azure/azure-sdk-for-go/profiles/latest/network/mgmt/network"
	"github.com/Azure/go-autorest/autorest/azure/auth"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/pkg/models"
	"github.com/sirupsen/logrus"
)

type Client struct {
	config           *config.AzureConfig
	logger           *logrus.Logger
	subscriptionID   string
	ComputeClient    compute.VirtualMachinesClient
	StorageClient    storage.AccountsClient
	KeyVaultClient   keyvault.VaultsClient
	NetworkClient    network.SecurityGroupsClient
}

func NewClient(cfg *config.AzureConfig) (*Client, error) {
	logger := logrus.New()
	logger.SetLevel(logrus.InfoLevel)

	if cfg.SubscriptionID == "" {
		return nil, fmt.Errorf("azure subscription ID is required")
	}

	// Create authorizer
	authorizer, err := auth.NewAuthorizerFromEnvironment()
	if err != nil {
		// Try client credentials if environment auth fails
		if cfg.ClientID != "" && cfg.ClientSecret != "" && cfg.TenantID != "" {
			clientCredentialsConfig := auth.NewClientCredentialsConfig(cfg.ClientID, cfg.ClientSecret, cfg.TenantID)
			authorizer, err = clientCredentialsConfig.Authorizer()
			if err != nil {
				return nil, fmt.Errorf("failed to create Azure authorizer: %w", err)
			}
		} else {
			return nil, fmt.Errorf("failed to create Azure authorizer and no client credentials provided: %w", err)
		}
	}

	client := &Client{
		config:         cfg,
		logger:         logger,
		subscriptionID: cfg.SubscriptionID,
	}

	// Initialize service clients
	client.ComputeClient = compute.NewVirtualMachinesClient(cfg.SubscriptionID)
	client.ComputeClient.Authorizer = authorizer

	client.StorageClient = storage.NewAccountsClient(cfg.SubscriptionID)
	client.StorageClient.Authorizer = authorizer

	client.KeyVaultClient = keyvault.NewVaultsClient(cfg.SubscriptionID)
	client.KeyVaultClient.Authorizer = authorizer

	client.NetworkClient = network.NewSecurityGroupsClient(cfg.SubscriptionID)
	client.NetworkClient.Authorizer = authorizer

	return client, nil
}

func (c *Client) GetVirtualMachines(ctx context.Context) ([]models.AzureVirtualMachine, error) {
	c.logger.Info("Retrieving Azure Virtual Machines")

	var vms []models.AzureVirtualMachine

	// If specific resource groups are configured, iterate through them
	if len(c.config.ResourceGroups) > 0 {
		for _, rg := range c.config.ResourceGroups {
			result, err := c.ComputeClient.List(ctx, rg)
			if err != nil {
				c.logger.Errorf("Failed to get VMs for resource group %s: %v", rg, err)
				continue
			}

			for result.NotDone() {
				for _, vm := range result.Values() {
					azureVM := models.AzureVirtualMachine{
						ID:            *vm.ID,
						Name:          *vm.Name,
						Location:      *vm.Location,
						ResourceGroup: rg,
						Tags:          make(map[string]string),
					}

					if vm.VirtualMachineProperties != nil {
						if vm.VirtualMachineProperties.HardwareProfile != nil && vm.VirtualMachineProperties.HardwareProfile.VMSize != "" {
							azureVM.Size = string(vm.VirtualMachineProperties.HardwareProfile.VMSize)
						}

						if vm.VirtualMachineProperties.StorageProfile != nil && vm.VirtualMachineProperties.StorageProfile.OsDisk != nil {
							azureVM.OSType = string(vm.VirtualMachineProperties.StorageProfile.OsDisk.OsType)
						}

						if vm.VirtualMachineProperties.InstanceView != nil && len(*vm.VirtualMachineProperties.InstanceView.Statuses) > 0 {
							statuses := *vm.VirtualMachineProperties.InstanceView.Statuses
							if len(statuses) > 0 && statuses[0].DisplayStatus != nil {
								azureVM.PowerState = *statuses[0].DisplayStatus
							}
						}

						if vm.VirtualMachineProperties.NetworkProfile != nil && vm.VirtualMachineProperties.NetworkProfile.NetworkInterfaces != nil {
							for _, nic := range *vm.VirtualMachineProperties.NetworkProfile.NetworkInterfaces {
								if nic.ID != nil {
									azureVM.NetworkInterfaces = append(azureVM.NetworkInterfaces, *nic.ID)
								}
							}
						}
					}

					if vm.Tags != nil {
						for key, value := range vm.Tags {
							if value != nil {
								azureVM.Tags[key] = *value
							}
						}
					}

					vms = append(vms, azureVM)
				}

				err = result.NextWithContext(ctx)
				if err != nil {
					c.logger.Errorf("Failed to get next page of VMs: %v", err)
					break
				}
			}
		}
	} else {
		// List all VMs in subscription (this requires listing all resource groups first)
		c.logger.Info("No specific resource groups configured, this would require additional permissions to list all RGs")
	}

	c.logger.Infof("Retrieved %d Azure Virtual Machines", len(vms))
	return vms, nil
}

func (c *Client) GetStorageAccounts(ctx context.Context) ([]models.AzureStorageAccount, error) {
	c.logger.Info("Retrieving Azure Storage Accounts")

	var storageAccounts []models.AzureStorageAccount

	// If specific resource groups are configured, iterate through them
	if len(c.config.ResourceGroups) > 0 {
		for _, rg := range c.config.ResourceGroups {
			result, err := c.StorageClient.ListByResourceGroup(ctx, rg)
			if err != nil {
				c.logger.Errorf("Failed to get storage accounts for resource group %s: %v", rg, err)
				continue
			}

			for result.NotDone() {
				for _, account := range result.Values() {
					storageAccount := models.AzureStorageAccount{
						ID:            *account.ID,
						Name:          *account.Name,
						Location:      *account.Location,
						ResourceGroup: rg,
						Tags:          make(map[string]string),
					}

					if account.Kind != "" {
						storageAccount.Kind = string(account.Kind)
					}

					if account.Sku != nil && account.Sku.Name != "" {
						storageAccount.SKU = string(account.Sku.Name)
					}

					if account.AccountProperties != nil {
						if account.AccountProperties.Encryption != nil && account.AccountProperties.Encryption.Services != nil {
							storageAccount.EncryptionEnabled = true
						}

						if account.AccountProperties.AllowBlobPublicAccess != nil {
							storageAccount.PublicAccess = *account.AccountProperties.AllowBlobPublicAccess
						}
					}

					if account.Tags != nil {
						for key, value := range account.Tags {
							if value != nil {
								storageAccount.Tags[key] = *value
							}
						}
					}

					storageAccounts = append(storageAccounts, storageAccount)
				}

				err = result.NextWithContext(ctx)
				if err != nil {
					c.logger.Errorf("Failed to get next page of storage accounts: %v", err)
					break
				}
			}
		}
	}

	c.logger.Infof("Retrieved %d Azure Storage Accounts", len(storageAccounts))
	return storageAccounts, nil
}

func (c *Client) GetKeyVaults(ctx context.Context) ([]models.AzureKeyVault, error) {
	c.logger.Info("Retrieving Azure Key Vaults")

	var keyVaults []models.AzureKeyVault

	// If specific resource groups are configured, iterate through them
	if len(c.config.ResourceGroups) > 0 {
		for _, rg := range c.config.ResourceGroups {
			result, err := c.KeyVaultClient.ListByResourceGroup(ctx, rg, nil)
			if err != nil {
				c.logger.Errorf("Failed to get key vaults for resource group %s: %v", rg, err)
				continue
			}

			for result.NotDone() {
				for _, vault := range result.Values() {
					keyVault := models.AzureKeyVault{
						ID:            *vault.ID,
						Name:          *vault.Name,
						Location:      *vault.Location,
						ResourceGroup: rg,
						Tags:          make(map[string]string),
					}

					if vault.Properties != nil {
						if vault.Properties.Sku != nil && vault.Properties.Sku.Name != "" {
							keyVault.SKU = string(vault.Properties.Sku.Name)
						}

						if vault.Properties.EnableSoftDelete != nil {
							keyVault.SoftDelete = *vault.Properties.EnableSoftDelete
						}

						if vault.Properties.EnablePurgeProtection != nil {
							keyVault.PurgeProtection = *vault.Properties.EnablePurgeProtection
						}

						if vault.Properties.NetworkAcls != nil && vault.Properties.NetworkAcls.DefaultAction != "" {
							keyVault.NetworkACLs = string(vault.Properties.NetworkAcls.DefaultAction)
						}
					}

					if vault.Tags != nil {
						for key, value := range vault.Tags {
							if value != nil {
								keyVault.Tags[key] = *value
							}
						}
					}

					keyVaults = append(keyVaults, keyVault)
				}

				err = result.NextWithContext(ctx)
				if err != nil {
					c.logger.Errorf("Failed to get next page of key vaults: %v", err)
					break
				}
			}
		}
	}

	c.logger.Infof("Retrieved %d Azure Key Vaults", len(keyVaults))
	return keyVaults, nil
}

func (c *Client) GetNetworkSecurityGroups(ctx context.Context) ([]models.AzureNetworkSecurityGroup, error) {
	c.logger.Info("Retrieving Azure Network Security Groups")

	var nsgs []models.AzureNetworkSecurityGroup

	// If specific resource groups are configured, iterate through them
	if len(c.config.ResourceGroups) > 0 {
		for _, rg := range c.config.ResourceGroups {
			result, err := c.NetworkClient.List(ctx, rg)
			if err != nil {
				c.logger.Errorf("Failed to get NSGs for resource group %s: %v", rg, err)
				continue
			}

			for result.NotDone() {
				for _, nsg := range result.Values() {
					azureNSG := models.AzureNetworkSecurityGroup{
						ID:            *nsg.ID,
						Name:          *nsg.Name,
						Location:      *nsg.Location,
						ResourceGroup: rg,
						SecurityRules: []models.AzureSecurityRule{},
						Tags:          make(map[string]string),
					}

					if nsg.SecurityGroupPropertiesFormat != nil && nsg.SecurityGroupPropertiesFormat.SecurityRules != nil {
						for _, rule := range *nsg.SecurityGroupPropertiesFormat.SecurityRules {
							azureRule := models.AzureSecurityRule{
								Name: *rule.Name,
							}

							if rule.SecurityRulePropertiesFormat != nil {
								if rule.SecurityRulePropertiesFormat.Protocol != "" {
									azureRule.Protocol = string(rule.SecurityRulePropertiesFormat.Protocol)
								}
								if rule.SecurityRulePropertiesFormat.Direction != "" {
									azureRule.Direction = string(rule.SecurityRulePropertiesFormat.Direction)
								}
								if rule.SecurityRulePropertiesFormat.Access != "" {
									azureRule.Access = string(rule.SecurityRulePropertiesFormat.Access)
								}
								if rule.SecurityRulePropertiesFormat.Priority != nil {
									azureRule.Priority = int(*rule.SecurityRulePropertiesFormat.Priority)
								}
								if rule.SecurityRulePropertiesFormat.SourceAddressPrefix != nil {
									azureRule.SourceAddressPrefix = *rule.SecurityRulePropertiesFormat.SourceAddressPrefix
								}
								if rule.SecurityRulePropertiesFormat.DestinationAddressPrefix != nil {
									azureRule.DestinationAddressPrefix = *rule.SecurityRulePropertiesFormat.DestinationAddressPrefix
								}
								if rule.SecurityRulePropertiesFormat.SourcePortRange != nil {
									azureRule.SourcePortRange = *rule.SecurityRulePropertiesFormat.SourcePortRange
								}
								if rule.SecurityRulePropertiesFormat.DestinationPortRange != nil {
									azureRule.DestinationPortRange = *rule.SecurityRulePropertiesFormat.DestinationPortRange
								}
							}

							azureNSG.SecurityRules = append(azureNSG.SecurityRules, azureRule)
						}
					}

					if nsg.Tags != nil {
						for key, value := range nsg.Tags {
							if value != nil {
								azureNSG.Tags[key] = *value
							}
						}
					}

					nsgs = append(nsgs, azureNSG)
				}

				err = result.NextWithContext(ctx)
				if err != nil {
					c.logger.Errorf("Failed to get next page of NSGs: %v", err)
					break
				}
			}
		}
	}

	c.logger.Infof("Retrieved %d Azure Network Security Groups", len(nsgs))
	return nsgs, nil
}

func (c *Client) ValidateCredentials(ctx context.Context) error {
	c.logger.Info("Validating Azure credentials")

	// Try to list storage accounts as a simple validation
	if len(c.config.ResourceGroups) > 0 {
		_, err := c.StorageClient.ListByResourceGroup(ctx, c.config.ResourceGroups[0])
		if err != nil {
			return fmt.Errorf("failed to validate Azure credentials: %w", err)
		}
	} else {
		// If no resource groups specified, try to list all storage accounts
		_, err := c.StorageClient.List(ctx)
		if err != nil {
			return fmt.Errorf("failed to validate Azure credentials: %w", err)
		}
	}

	c.logger.Info("Azure credentials validated successfully")
	return nil
}