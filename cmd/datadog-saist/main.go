package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DataDog/datadog-saist/internal/analysis"
	"github.com/DataDog/datadog-saist/internal/model"
)

const (
	DefaultRequestTimeoutSec = 30
	DefaultFileConcurrency   = 20
)

func main() {
	var directory string
	var output string
	var debug bool
	var detectionModelStr string
	var validationModelStr string
	var openaiBaseURL string
	var apiKey string
	var requestTimeoutSec int
	var fileConcurrency int
	var writePrompts bool
	var isAIGateway bool
	var aiGuardEnabled bool
	var jwtToken string
	var orgID int64
	var repositoryID string
	var localPrompts analysis.LocalPromptOptions
	var skipIndexing bool

	startTimestamp := time.Now()

	availableModels := strings.Join(model.GetAllModelStrings(), ", ")
	flag.StringVar(&directory, "directory", "", "Directory to analyze (required)")
	flag.StringVar(&output, "output", "", "Output file path (required)")
	flag.StringVar(&detectionModelStr, "detection-model", "",
		fmt.Sprintf("Model to use for detection (required). Available: %s", availableModels))
	flag.StringVar(&validationModelStr, "validation-model", "",
		fmt.Sprintf("Model to use for validation (required). Available: %s", availableModels))
	flag.BoolVar(&debug, "debug", false, "Enable debug mode for verbose output")
	flag.StringVar(&openaiBaseURL, "openai-base-url", "", "Custom OpenAI base URL (optional)")
	flag.StringVar(&apiKey, "api-key", "",
		"API key for the selected model's provider (optional, falls back to provider-specific env vars)")
	flag.IntVar(&requestTimeoutSec, "request-timeout-sec", DefaultRequestTimeoutSec,
		"Request timeout in seconds for LLM API calls (default: 30)")
	flag.IntVar(&fileConcurrency, "file-concurrency", DefaultFileConcurrency,
		"Number of concurrent files to analyze (default: 20)")
	flag.BoolVar(&writePrompts, "write-prompts", false,
		"Write prompts to files during analysis (suffix .userprompt and .systemprompt)")
	flag.BoolVar(&isAIGateway, "ai-gateway", false, "Use AI Gateway format for models (provider/model)")
	flag.BoolVar(&aiGuardEnabled, "ai-guard", false, "Enable AI Guard headers for AI Gateway requests")
	flag.StringVar(&jwtToken, "jwt-token", "", "JWT Token to use when fetching prompts")
	flag.Int64Var(&orgID, "org-id", 0, "Datadog organization ID (required with --ai-gateway)")
	flag.StringVar(&repositoryID, "repository-id", "", "Datadog repository ID (required with --ai-gateway)")
	flag.BoolVar(&localPrompts.Enabled, "local-prompts", false,
		"Use embedded Markdown rules instead of API rules")
	flag.StringVar(&localPrompts.File, "local-prompt-file", "",
		"Load only this datadog-<language>-<rule>.md rule (requires --local-prompts)")
	flag.StringVar(&localPrompts.ExpectedSHA256, "local-prompt-sha256", "",
		"Require the local prompt file to match this SHA-256")
	flag.BoolVar(&skipIndexing, "skip-indexing", false,
		"Disable cross-file context indexing (reduces memory usage; related files will not be included in prompts)")
	flag.Parse()

	if directory == "" {
		fmt.Fprintf(os.Stderr, "Error: --directory flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if output == "" {
		fmt.Fprintf(os.Stderr, "Error: --output flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if detectionModelStr == "" {
		fmt.Fprintf(os.Stderr, "Error: --detection-model flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if validationModelStr == "" {
		fmt.Fprintf(os.Stderr, "Error: --validation-model flag is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if err := validateAIGatewayFlags(isAIGateway, orgID, repositoryID); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		flag.Usage()
		os.Exit(1)
	}

	detectionModel, err := model.GetModelOrPassthrough(detectionModelStr, isAIGateway)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\nAvailable models: %s\n", err, availableModels)
		os.Exit(1)
	}

	validationModel, err := model.GetModelOrPassthrough(validationModelStr, isAIGateway)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\nAvailable models: %s\n", err, availableModels)
		os.Exit(1)
	}

	// Validate that custom models have baseURL
	if detectionModel.RawAPIModel != "" && openaiBaseURL == "" {
		fmt.Fprintf(os.Stderr, "Error: custom models require --openai-base-url to be specified\n")
		os.Exit(1)
	}

	if validationModel.RawAPIModel != "" && openaiBaseURL == "" {
		fmt.Fprintf(os.Stderr, "Error: custom models require --openai-base-url to be specified\n")
		os.Exit(1)
	}

	result, err := analysis.RunAnalysis(context.Background(), directory, detectionModelStr, validationModelStr,
		output, debug, openaiBaseURL, requestTimeoutSec, fileConcurrency, writePrompts, isAIGateway,
		aiGuardEnabled, apiKey, jwtToken, orgID, repositoryID, localPrompts, skipIndexing)

	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "error calling RunAnalysis: %s", err)
		os.Exit(1)
	}

	// Log basic result summary
	if debug {
		fmt.Printf("Analysis completed: %d violations found across %d files using %d rules\n",
			len(result.Violations), len(result.FilesAnalyzed), len(result.Rules))
	}

	analysisDuration := time.Since(startTimestamp)
	fmt.Fprintf(os.Stderr, "\nAnalysis completed in %.2f seconds\n", analysisDuration.Seconds())
}

func validateAIGatewayFlags(isAIGateway bool, orgID int64, repositoryID string) error {
	if !isAIGateway {
		return nil
	}
	if orgID <= 0 {
		return errors.New("--org-id must be greater than zero when --ai-gateway is enabled")
	}
	if strings.TrimSpace(repositoryID) == "" {
		return errors.New("--repository-id flag is required when --ai-gateway is enabled")
	}
	return nil
}
