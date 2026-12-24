package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/hostguard/hostguard/agent/internal/config"
	"github.com/hostguard/hostguard/agent/internal/runner"
)

var version = "0.1.0"

func main() {
	cfgPath := flag.String("config", "/etc/hostguard/agent.yaml", "config file")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("module", "agent")
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("load config", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	r, err := runner.New(cfg, version, log)
	if err != nil {
		log.Error("init", "err", err)
		os.Exit(1)
	}
	if err := r.Run(ctx); err != nil && ctx.Err() == nil {
		log.Error("run", "err", err)
		os.Exit(1)
	}
}
