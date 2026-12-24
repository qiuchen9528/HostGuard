#!/usr/bin/env bash
exec "$(dirname "$0")/deploy/scripts/hostguard.sh" restart "$@"
