package events

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

type fakeChannel struct {
	exchange     string
	kind         string
	routingKey   string
	published    amqp.Publishing
	publishCalls int
	failFirst    bool
}

func (f *fakeChannel) ExchangeDeclare(name, kind string, _, _, _, _ bool, _ amqp.Table) error {
	f.exchange = name
	f.kind = kind
	return nil
}

func (f *fakeChannel) PublishWithDeferredConfirmWithContext(_ context.Context, exchange, key string, _, _ bool, msg amqp.Publishing) (*amqp.DeferredConfirmation, error) {
	f.publishCalls++
	if f.failFirst && f.publishCalls == 1 {
		return nil, errors.New("channel closed")
	}
	f.exchange = exchange
	f.routingKey = key
	f.published = msg
	// nil confirmation = treat as acked (publisher handles nil).
	return nil, nil
}

func (f *fakeChannel) Close() error { return nil }

func TestPublishEnvelopeAndRouting(t *testing.T) {
	fake := &fakeChannel{}
	p := NewRabbitMQPublisher("amqp://unused")
	p.dial = func(string) (publishChannel, func() error, error) { return fake, nil, nil }
	p.now = func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) }

	err := p.Publish(context.Background(), "user.registered", map[string]any{
		"userId": "u1", "email": "a@example.com", "fullName": "A", "role": "customer",
		"verificationToken": "tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	if fake.exchange != "platform.events" || fake.kind != "topic" {
		t.Fatalf("exchange=%q kind=%q", fake.exchange, fake.kind)
	}
	if fake.routingKey != "user.registered" {
		t.Fatalf("routing key=%q", fake.routingKey)
	}
	if fake.published.DeliveryMode != amqp.Persistent || fake.published.ContentType != "application/json" {
		t.Fatalf("publishing=%+v", fake.published)
	}
	var env Envelope
	if err := json.Unmarshal(fake.published.Body, &env); err != nil {
		t.Fatal(err)
	}
	if env.EventType != "user.registered" || env.Version != 1 || env.Producer != "auth-service" ||
		env.OccurredAt != "2026-12-25T12:00:00Z" || env.EventID == "" ||
		env.Payload["userId"] != "u1" || env.Payload["verificationToken"] != "tok" {
		t.Fatalf("envelope=%+v", env)
	}
	if fake.published.MessageId != env.EventID {
		t.Fatalf("message id %q != event id %q", fake.published.MessageId, env.EventID)
	}
}

func TestPublishReconnectsOnceOnFailure(t *testing.T) {
	first := &fakeChannel{failFirst: true}
	second := &fakeChannel{}
	dials := 0
	p := NewRabbitMQPublisher("amqp://unused")
	p.dial = func(string) (publishChannel, func() error, error) {
		dials++
		if dials == 1 {
			return first, nil, nil
		}
		return second, nil, nil
	}
	if err := p.Publish(context.Background(), "user.registered", map[string]any{"userId": "u1"}); err != nil {
		t.Fatal(err)
	}
	if dials != 2 || second.publishCalls != 1 {
		t.Fatalf("dials=%d second calls=%d", dials, second.publishCalls)
	}
}
