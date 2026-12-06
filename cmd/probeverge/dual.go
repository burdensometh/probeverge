package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"time"

	"probeverge/internal/control"
	pathspec "probeverge/internal/path"
	"probeverge/internal/probe"
)

// dual runs the full two-candidate story end to end: parallel probing,
// trusted-only selection by largest payload, in-flight path pinning, failover
// and an explanation of every routing decision.
func dual(args []string) error {
	flags := flag.NewFlagSet("dual", flag.ContinueOnError)
	alphaMax := flags.Int("alpha-max", 1437, "alpha candidate maximum datagram")
	betaMax := flags.Int("beta-max", 1189, "beta candidate maximum datagram")
	bytesCount := flags.Int("bytes", 4096, "deterministic payload size per message")
	alphaLossy := flags.Bool("alpha-lossy", false, "make alpha drop every probe so only beta can prove")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *bytesCount < 0 {
		return errors.New("bytes must be non-negative")
	}
	config := probe.DefaultConfig()
	config.CeilingDatagram = 4096
	config.AttemptTimeout = 80 * time.Millisecond
	service, err := control.NewService(control.Options{ProbeConfig: config})
	if err != nil {
		return err
	}
	defer service.Close()

	alphaSpec := control.DualCandidateSpec{Label: "alpha", Definition: dualDefinition("loop-alpha", *alphaMax)}
	if *alphaLossy {
		for attempt := uint64(1); attempt <= 6; attempt++ {
			alphaSpec.Actions = append(alphaSpec.Actions, pathspec.PlannedAction{Attempt: attempt, Action: pathspec.ActionDrop})
		}
	}
	betaSpec := control.DualCandidateSpec{Label: "beta", Definition: dualDefinition("loop-beta", *betaMax)}
	if _, err := service.Dual().CreateGroup("logical-pair", alphaSpec, betaSpec); err != nil {
		return err
	}

	view, err := service.Dual().ProbeBoth(context.Background(), "logical-pair")
	if err != nil {
		return err
	}
	identity, firstDecision, err := service.Dual().Select("logical-pair")
	if err != nil {
		return err
	}

	firstMessage := deterministicPayload(*bytesCount)
	first, err := service.Dual().DeliverForMessage(control.DualFragmentRequest{
		Group: "logical-pair", MessageID: "dual-message-1", Data: firstMessage,
	}, nil)
	if err != nil {
		return err
	}
	if !first.Delivery.ByteEqual {
		return errors.New("first dual delivery did not reproduce original bytes")
	}

	// In the lossy case alpha never proved, so there is no healthy sibling to
	// fail over to. The story there is "untrusted path excluded"; explain it
	// without forcing a second failure.
	var failover map[string]any
	if !*alphaLossy {
		failedLabel := firstDecision.SelectedLabel
		if _, err := service.Dual().MarkFailed("logical-pair", failedLabel, "dual demo simulated path failure"); err != nil {
			return err
		}
		switched, switchDecision, selectErr := service.Dual().Select("logical-pair")
		if selectErr != nil {
			return selectErr
		}
		secondMessage := deterministicPayload(*bytesCount / 2)
		second, deliverErr := service.Dual().DeliverForMessage(control.DualFragmentRequest{
			Group: "logical-pair", MessageID: "dual-message-2", Data: secondMessage,
		}, nil)
		if deliverErr != nil {
			return deliverErr
		}
		if !second.Delivery.ByteEqual {
			return errors.New("second dual delivery did not reproduce original bytes")
		}
		failover = map[string]any{
			"failed_label": failedLabel, "switched_identity": switched, "decision": switchDecision,
			"message": "dual-message-2", "byte_equal": second.Delivery.ByteEqual,
			"message_1_kept_original_path": first.Identity.Canonical() != second.Identity.Canonical(),
		}
	} else {
		failover = map[string]any{
			"skipped": true,
			"reason":  "alpha never produced a trusted proof and was already excluded; no healthy sibling remains to fail over to",
		}
	}

	explanation, err := service.Dual().Explain("logical-pair")
	if err != nil {
		return err
	}

	result := map[string]any{
		"candidate_view": view,
		"first_selection": map[string]any{
			"identity": identity, "decision": firstDecision,
			"message": "dual-message-1", "byte_equal": first.Delivery.ByteEqual,
		},
		"failover":    failover,
		"explanation": explanation,
	}
	return writePretty(os.Stdout, result)
}

func dualDefinition(routeID string, maxDatagram int) pathspec.Definition {
	return pathspec.Definition{
		Key: pathspec.Key{
			RouteID: routeID, Source: "127.0.0.1:41000", Target: "127.0.0.1:42000", Family: pathspec.FamilyIPv4,
		},
		Generation: 1, MaxDatagram: maxDatagram, TransportHeader: 8, ApplicationHead: 36,
		CreatedAt: time.Now().UTC(), EvidenceTTL: 10 * time.Minute,
	}
}
