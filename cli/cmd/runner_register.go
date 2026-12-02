package cmd

import (
	"io"
	"os"
	"strings"

	"github.com/semaphoreui/semaphore/util"
	"github.com/spf13/cobra"
)

var runnerRegisterArgs struct {
	stdinRegistrationToken    bool
	registrationTokenFilePath string
	projectID                 int
	name                      string
	tags                      []string
	webhook                   string
	enabled                   bool
	nameSet                   bool
	webhookSet                bool
	tagsSet                   bool
}

func init() {
	runnerRegisterCmd.PersistentFlags().BoolVar(&runnerRegisterArgs.stdinRegistrationToken, "stdin-registration-token", false, "Read registration token from stdin")
	runnerRegisterCmd.PersistentFlags().StringVar(&runnerRegisterArgs.name, "name", "", "Runner name to register with")
	runnerRegisterCmd.PersistentFlags().StringSliceVar(&runnerRegisterArgs.tags, "tags", nil, "Runner tags (comma-separated or repeat the flag)")
	runnerRegisterCmd.PersistentFlags().StringVar(&runnerRegisterArgs.webhook, "webhook", "", "Runner webhook URL")
	runnerRegisterCmd.PersistentFlags().StringVar(&runnerRegisterArgs.registrationTokenFilePath, "registration-token-file", "", "Read registration token from a file")
	runnerRegisterCmd.PersistentFlags().BoolVar(&runnerRegisterArgs.enabled, "enabled", true, "Enable or disable the runner on the server")
	runnerRegisterCmd.PersistentFlags().IntVar(&runnerRegisterArgs.projectID, "project-id", 0, "Project ID for project-level runner (global runner if not provided)")
	runnerCmd.AddCommand(runnerRegisterCmd)
}

func readRegistrationTokenFromFile(path string) {
	tokenBytes, err := util.ReadBoundedFile(path, util.MaxSecretFileBytes, "runner registration token file")
	if err != nil {
		panic(err)
	}

	if len(tokenBytes) == 0 {
		panic("Empty registration token")
	}

	util.Config.Runner.RegistrationToken = strings.TrimSpace(string(tokenBytes))
}

func initRunnerRegistrationToken() {
	if runnerRegisterArgs.registrationTokenFilePath != "" {
		readRegistrationTokenFromFile(runnerRegisterArgs.registrationTokenFilePath)
		return
	}

	if util.Config.Runner.RegistrationTokenFile != "" {
		readRegistrationTokenFromFile(util.Config.Runner.RegistrationTokenFile)
		return
	}

	if !runnerRegisterArgs.stdinRegistrationToken {
		return
	}

	// Cap the stdin token the same way as token files: a pipe that never
	// stops or carries a huge payload must not be read into memory unbounded.
	tokenBytes, err := io.ReadAll(io.LimitReader(os.Stdin, util.MaxSecretFileBytes+1))
	if err != nil {
		panic(err)
	}

	if int64(len(tokenBytes)) > util.MaxSecretFileBytes {
		panic(&util.FileSizeLimitError{
			Purpose:  "runner registration token read from stdin",
			Path:     "<stdin>",
			Limit:    util.MaxSecretFileBytes,
			Observed: util.MaxSecretFileBytes + 1,
			AtLeast:  true,
		})
	}

	if len(tokenBytes) == 0 {
		panic("Empty registration token")
	}

	util.Config.Runner.RegistrationToken = strings.TrimSpace(string(tokenBytes))
}

func applyRunnerRegisterFlags(cmd *cobra.Command) {
	if cmd.PersistentFlags().Changed("name") {
		util.Config.Runner.Name = runnerRegisterArgs.name
	}
	if cmd.PersistentFlags().Changed("webhook") {
		util.Config.Runner.Webhook = runnerRegisterArgs.webhook
	}
	if cmd.PersistentFlags().Changed("tags") {
		util.Config.Runner.Tags = runnerRegisterArgs.tags
	}
	if cmd.PersistentFlags().Changed("enabled") {
		util.Config.Runner.Enabled = runnerRegisterArgs.enabled
	}
}

func registerRunner(cmd *cobra.Command) {

	configFile := util.ConfigInit(persistentFlags.configPath, persistentFlags.noConfig)

	initRunnerRegistrationToken()

	applyRunnerRegisterFlags(cmd)

	if runnerRegisterArgs.projectID > 0 {
		util.Config.Runner.ProjectID = &runnerRegisterArgs.projectID
	}

	taskPool := createRunnerJobPool()

	err := taskPool.Register(configFile)

	if err != nil {
		panic(err)
	}
}

var runnerRegisterCmd = &cobra.Command{
	Use:   "register",
	Short: "Register runner on the server",
	Run: func(cmd *cobra.Command, args []string) {
		registerRunner(cmd)
	},
}
