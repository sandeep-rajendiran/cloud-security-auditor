package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/config"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/assessment"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/aws"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/azure"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/providers/gcp"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/remediation"
	"github.com/sandeep-rajendiran/cloud-security-auditor/internal/reporting"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var (
	version = "1.0.0"
	buildTime = time.Now().Format("2006-01-02T15:04:05Z")
)

func main() {
	rootCmd := &cobra.Command{
		Use:     "auditor",
		Short:   "Cloud Security Auditor - Multi-Cloud Security Assessment Platform",
		Long:    `A comprehensive security assessment platform for AWS, Azure, and GCP environments with automated remediation capabilities.`,
		Version: fmt.Sprintf("%s (built %s)", version, buildTime),
		Run: func(cmd *cobra.Command, args []string) {
			runServer()
		},
	}

	// Global flags
	rootCmd.PersistentFlags().StringP("config", "c", "config.yaml", "Configuration file path")
	rootCmd.PersistentFlags().StringP("log-level", "l", "info", "Log level (debug, info, warn, error)")
	rootCmd.PersistentFlags().BoolP("verbose", "v", false, "Verbose output")

	// Add subcommands
	rootCmd.AddCommand(
		createAssessCommand(),
		createReportCommand(),
		createRemediateCommand(),
		createScanCommand(),
		createServerCommand(),
	)

	if err := rootCmd.Execute(); err != nil {
		log.Fatal(err)
	}
}

func createAssessCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "assess",
		Short: "Run security assessment",
		Long:  "Perform comprehensive security assessment across cloud providers",
		Run: func(cmd *cobra.Command, args []string) {
			runAssessment(cmd)
		},
	}

	cmd.Flags().StringSliceP("providers", "p", []string{"aws", "azure", "gcp"}, "Cloud providers to assess")
	cmd.Flags().StringP("profile", "", "default", "AWS profile to use")
	cmd.Flags().StringP("subscription", "", "", "Azure subscription ID")
	cmd.Flags().StringP("project", "", "", "GCP project ID")
	cmd.Flags().StringP("output", "o", "report.json", "Output file for assessment results")
	cmd.Flags().StringP("format", "f", "json", "Output format (json, yaml, html)")

	return cmd
}

func createReportCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Generate security reports",
		Long:  "Generate comprehensive security reports from assessment data",
		Run: func(cmd *cobra.Command, args []string) {
			runReporting(cmd)
		},
	}

	cmd.Flags().StringP("input", "i", "assessment.json", "Input assessment file")
	cmd.Flags().StringP("output", "o", "security-report.html", "Output report file")
	cmd.Flags().StringP("format", "f", "html", "Report format (html, pdf, json)")
	cmd.Flags().StringP("template", "t", "executive", "Report template (executive, technical, compliance)")

	return cmd
}

func createRemediateCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remediate",
		Short: "Apply security remediations",
		Long:  "Apply automated security remediations based on assessment findings",
		Run: func(cmd *cobra.Command, args []string) {
			runRemediation(cmd)
		},
	}

	cmd.Flags().StringP("input", "i", "assessment.json", "Input assessment file")
	cmd.Flags().BoolP("dry-run", "d", true, "Perform dry run without applying changes")
	cmd.Flags().StringSliceP("severity", "s", []string{"critical", "high"}, "Severity levels to remediate")
	cmd.Flags().BoolP("interactive", "", false, "Interactive mode for confirmation")

	return cmd
}

func createScanCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Quick security scan",
		Long:  "Perform quick security scan of cloud resources",
		Run: func(cmd *cobra.Command, args []string) {
			runQuickScan(cmd)
		},
	}

	cmd.Flags().StringSliceP("providers", "p", []string{"aws"}, "Cloud providers to scan")
	cmd.Flags().StringSliceP("services", "s", []string{}, "Specific services to scan")
	cmd.Flags().BoolP("verbose", "v", false, "Verbose output")

	return cmd
}

func createServerCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Start web server",
		Long:  "Start the web server for dashboard and API",
		Run: func(cmd *cobra.Command, args []string) {
			runServer()
		},
	}

	cmd.Flags().IntP("port", "p", 8080, "Server port")
	cmd.Flags().StringP("host", "", "0.0.0.0", "Server host")

	return cmd
}

func runAssessment(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		logrus.Fatal("Failed to load configuration:", err)
	}

	providers, _ := cmd.Flags().GetStringSlice("providers")
	output, _ := cmd.Flags().GetString("output")
	format, _ := cmd.Flags().GetString("format")

	logrus.Info("Starting multi-cloud security assessment...")

	assessor := assessment.NewMultiCloudAssessor(cfg)
	
	ctx := context.Background()
	result, err := assessor.RunAssessment(ctx, providers)
	if err != nil {
		logrus.Fatal("Assessment failed:", err)
	}

	reporter := reporting.NewReporter(cfg)
	if err := reporter.SaveResults(result, output, format); err != nil {
		logrus.Fatal("Failed to save results:", err)
	}

	logrus.Infof("Assessment completed. Results saved to %s", output)
}

func runReporting(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		logrus.Fatal("Failed to load configuration:", err)
	}

	input, _ := cmd.Flags().GetString("input")
	output, _ := cmd.Flags().GetString("output")
	format, _ := cmd.Flags().GetString("format")
	template, _ := cmd.Flags().GetString("template")

	logrus.Info("Generating security report...")

	reporter := reporting.NewReporter(cfg)
	if err := reporter.GenerateReport(input, output, format, template); err != nil {
		logrus.Fatal("Failed to generate report:", err)
	}

	logrus.Infof("Report generated: %s", output)
}

func runRemediation(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		logrus.Fatal("Failed to load configuration:", err)
	}

	input, _ := cmd.Flags().GetString("input")
	dryRun, _ := cmd.Flags().GetBool("dry-run")
	severities, _ := cmd.Flags().GetStringSlice("severity")

	logrus.Info("Starting automated remediation...")

	remediator := remediation.NewRemediator(cfg)
	
	ctx := context.Background()
	result, err := remediator.ApplyRemediations(ctx, input, dryRun, severities)
	if err != nil {
		logrus.Fatal("Remediation failed:", err)
	}

	logrus.Infof("Remediation completed. %d issues addressed", result.RemediatedCount)
}

func runQuickScan(cmd *cobra.Command) {
	cfg, err := config.Load()
	if err != nil {
		logrus.Fatal("Failed to load configuration:", err)
	}

	providers, _ := cmd.Flags().GetStringSlice("providers")
	services, _ := cmd.Flags().GetStringSlice("services")

	logrus.Info("Starting quick security scan...")

	scanner := assessment.NewQuickScanner(cfg)
	
	ctx := context.Background()
	findings, err := scanner.QuickScan(ctx, providers, services)
	if err != nil {
		logrus.Fatal("Quick scan failed:", err)
	}

	logrus.Infof("Quick scan completed. Found %d potential issues", len(findings))
	for _, finding := range findings {
		logrus.Warnf("[%s] %s: %s", finding.Severity, finding.ResourceType, finding.Description)
	}
}

func runServer() {
	cfg, err := config.Load()
	if err != nil {
		logrus.Fatal("Failed to load configuration:", err)
	}

	// Set gin mode
	if cfg.Environment == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	app := gin.Default()

	// Health check endpoint
	app.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"status":  "healthy",
			"version": version,
			"time":    time.Now().Unix(),
		})
	})

	// API routes
	api := app.Group("/api/v1")
	{
		// Assessment endpoints
		api.POST("/assess", handleAssessment)
		api.GET("/assess/:id", handleGetAssessment)
		api.GET("/assess/:id/status", handleAssessmentStatus)

		// Reporting endpoints
		api.GET("/reports", handleListReports)
		api.GET("/reports/:id", handleGetReport)
		api.POST("/reports/generate", handleGenerateReport)

		// Remediation endpoints
		api.POST("/remediate", handleRemediation)
		api.GET("/remediate/:id", handleGetRemediation)

		// Dashboard endpoints
		api.GET("/dashboard/metrics", handleDashboardMetrics)
		api.GET("/dashboard/findings", handleDashboardFindings)
	}

	// Serve static files for dashboard
	app.Static("/static", "./web/dashboard/static")
	app.StaticFile("/", "./web/dashboard/index.html")

	// Graceful shutdown
	server := &gin.Engine{}
	*server = *app

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		sigChan := make(chan os.Signal, 1)
		signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
		<-sigChan

		logrus.Info("Shutting down server...")
		cancel()
	}()

	port := cfg.Server.Port
	if port == 0 {
		port = 8080
	}

	logrus.Infof("Starting server on port %d", port)
	if err := app.Run(fmt.Sprintf(":%d", port)); err != nil {
		logrus.Fatal("Failed to start server:", err)
	}
}

// Placeholder handlers - to be implemented
func handleAssessment(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleGetAssessment(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleAssessmentStatus(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleListReports(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleGetReport(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleGenerateReport(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleRemediation(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleGetRemediation(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleDashboardMetrics(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}

func handleDashboardFindings(c *gin.Context) {
	c.JSON(501, gin.H{"error": "Not implemented yet"})
}