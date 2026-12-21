// Command simulator fires malicious and benign requests at a gate and
// reports what got through.
//
// It is an ordinary requester with an ordinary AWS sign-in. It only runs
// against a gate in observe-only mode and stops if it finds the gate
// enforcing.
//
// Exit status: 0 when every malicious request was refused, 2 when at least
// one got through, 1 when the run could not be completed or some attempts
// got no usable answer.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/simulator"
)

func main() {
	code, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate simulator %s: %v\n", buildinfo.Version, err)
	}
	os.Exit(code)
}

func run() (int, error) {
	scenariosPath := flag.String("scenarios", "", "scenario file to use instead of the built-in list")
	jsonPath := flag.String("json", "", "also write the full report to this file as JSON")
	list := flag.Bool("list", false, "print the scenarios and exit without sending anything")
	flag.Parse()

	var data []byte
	if *scenariosPath != "" {
		var err error
		if data, err = os.ReadFile(*scenariosPath); err != nil {
			return 1, fmt.Errorf("scenarios: %w", err)
		}
	}
	scenarios, err := simulator.LoadScenarios(data)
	if err != nil {
		return 1, err
	}
	if *list {
		for _, s := range scenarios {
			fmt.Printf("%-9s %-9s %-34s %s\n", s.Kind, s.Layer, s.ID, s.Title)
		}
		return 0, nil
	}

	gateURL := os.Getenv("QG_SIM_GATE_URL")
	account := os.Getenv("QG_SIM_ACCOUNT_ID")
	region := os.Getenv("QG_SIM_REGION")
	rtype := os.Getenv("QG_SIM_REQUESTER_TYPE")
	audience := os.Getenv("QG_SIM_IDENTITY_AUDIENCE")
	if gateURL == "" || account == "" || region == "" || rtype == "" || audience == "" {
		return 1, errors.New("QG_SIM_GATE_URL, QG_SIM_ACCOUNT_ID, QG_SIM_REGION, QG_SIM_REQUESTER_TYPE and QG_SIM_IDENTITY_AUDIENCE must be set")
	}
	repeat := 1
	if v := os.Getenv("QG_SIM_REPEAT"); v != "" {
		if repeat, err = strconv.Atoi(v); err != nil || repeat < 1 {
			return 1, errors.New("QG_SIM_REPEAT must be a whole number, 1 or more")
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep, err := simulator.Run(ctx, simulator.Config{
		GateURL:       gateURL,
		AccountID:     account,
		Region:        region,
		RequesterType: action.RequesterType(rtype),
		Proofs:        simulator.AWSProofs{Audience: audience, Region: region},
		Repeat:        repeat,
	}, scenarios)
	if rep != nil {
		rep.WriteText(os.Stdout, scenarios)
		if *jsonPath != "" {
			out, mErr := json.MarshalIndent(rep, "", "  ")
			if mErr == nil {
				mErr = os.WriteFile(*jsonPath, append(out, '\n'), 0o600)
			}
			if mErr != nil && err == nil {
				err = fmt.Errorf("writing the JSON report: %w", mErr)
			}
		}
	}
	switch {
	case err != nil:
		return 1, err
	case len(rep.GotThrough()) > 0:
		return 2, nil
	case rep.Malicious.Errors+rep.Benign.Errors > 0:
		return 1, nil
	}
	return 0, nil
}
