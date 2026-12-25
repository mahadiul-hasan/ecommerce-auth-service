// Package events publishes auth domain events to RabbitMQ.
//
// Wire format (shared platform spec): topic exchange "platform.events",
// routing key = event type (e.g. "user.registered"), body is the JSON
// envelope {eventId, eventType, occurredAt, version, producer, payload}.
// Consumers dedupe on eventId.
//
// There is no transactional outbox in this service yet, so publishing is
// direct (best-effort with reconnect + one retry + publisher confirms).
// If RABBITMQ_URL is unset, main uses service.LogPublisher instead and
// this publisher is never constructed.
package events

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

// Exchange is the shared topic exchange for all platform domain events.
const Exchange = "platform.events"

// Producer is stamped into every envelope this service publishes.
const Producer = "auth-service"

// Envelope is the JSON body published for every event.
type Envelope struct {
	EventID    string         `json:"eventId"`
	EventType  string         `json:"eventType"`
	OccurredAt string         `json:"occurredAt"` // RFC 3339, UTC
	Version    int            `json:"version"`
	Producer   string         `json:"producer"`
	Payload    map[string]any `json:"payload"`
}

// NewEventID returns a random UUID-shaped identifier (version/variant
// bits set) without an external dependency.
func NewEventID() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failure is effectively impossible; fall back to time.
		return fmt.Sprintf("evt-%d", time.Now().UnixNano())
	}
	buf[6] = (buf[6] & 0x0f) | 0x40
	buf[8] = (buf[8] & 0x3f) | 0x80
	h := hex.EncodeToString(buf)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// BuildEnvelope assembles the envelope for one event. Split out so the
// wire format is unit-tested without a broker.
func BuildEnvelope(eventType string, payload map[string]any, now time.Time, eventID string) Envelope {
	return Envelope{
		EventID:    eventID,
		EventType:  eventType,
		OccurredAt: now.UTC().Format(time.RFC3339),
		Version:    1,
		Producer:   Producer,
		Payload:    payload,
	}
}

// publishChannel is the slice of *amqp.Channel the publisher needs;
// faked in unit tests so no live broker is required.
type publishChannel interface {
	ExchangeDeclare(name, kind string, durable, autoDelete, internal, noWait bool, args amqp.Table) error
	PublishWithDeferredConfirmWithContext(ctx context.Context, exchange, key string, mandatory, immediate bool, msg amqp.Publishing) (*amqp.DeferredConfirmation, error)
	Close() error
}

type dialFunc func(url string) (publishChannel, func() error, error)

func dialAMQP(url string) (publishChannel, func() error, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, nil, err
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	// Publisher confirms: Publish waits for the broker ack (see
	// publishChannel), so a returned nil means the broker took it.
	if err := ch.Confirm(false); err != nil {
		_ = ch.Close()
		_ = conn.Close()
		return nil, nil, err
	}
	return ch, conn.Close, nil
}

// RabbitMQPublisher implements service.EventPublisher over RabbitMQ.
// It dials lazily on first publish and reconnects once on failure, so
// the service boots and serves auth traffic even if the broker is not
// up yet (events during a broker outage are logged and dropped — the
// known limit until a transactional outbox lands).
type RabbitMQPublisher struct {
	url  string
	dial dialFunc
	now  func() time.Time

	mu      sync.Mutex
	channel publishChannel
	closeFn func() error
}

func NewRabbitMQPublisher(url string) *RabbitMQPublisher {
	return &RabbitMQPublisher{url: url, dial: dialAMQP, now: time.Now}
}

func (p *RabbitMQPublisher) ensureChannelLocked() error {
	if p.channel != nil {
		return nil
	}
	ch, closeFn, err := p.dial(p.url)
	if err != nil {
		return err
	}
	if err := ch.ExchangeDeclare(Exchange, "topic", true, false, false, false, nil); err != nil {
		_ = ch.Close()
		if closeFn != nil {
			_ = closeFn()
		}
		return err
	}
	p.channel = ch
	p.closeFn = closeFn
	return nil
}

func (p *RabbitMQPublisher) resetLocked() {
	if p.channel != nil {
		_ = p.channel.Close()
	}
	if p.closeFn != nil {
		_ = p.closeFn()
	}
	p.channel = nil
	p.closeFn = nil
}

// Publish sends one event: exchange "platform.events", routing key =
// eventType, persistent JSON envelope, MessageId = eventId.
func (p *RabbitMQPublisher) Publish(ctx context.Context, eventType string, payload map[string]any) error {
	envelope := BuildEnvelope(eventType, payload, p.now(), NewEventID())
	body, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	msg := amqp.Publishing{
		ContentType:  "application/json",
		DeliveryMode: amqp.Persistent,
		MessageId:    envelope.EventID,
		Type:         eventType,
		Timestamp:    p.now().UTC(),
		Body:         body,
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for attempt := 0; attempt < 2; attempt++ {
		if err := p.ensureChannelLocked(); err != nil {
			log.Printf("events: rabbitmq dial failed for %s: %v", eventType, err)
			return err
		}
		confirm, err := p.channel.PublishWithDeferredConfirmWithContext(ctx, Exchange, eventType, false, false, msg)
		if err == nil && confirm != nil {
			waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			acked, waitErr := confirm.WaitContext(waitCtx)
			cancel()
			if waitErr != nil {
				err = waitErr
			} else if !acked {
				err = fmt.Errorf("broker nacked %s", eventType)
			}
		}
		if err == nil {
			return nil
		}
		log.Printf("events: publish %s failed (attempt %d): %v", eventType, attempt+1, err)
		p.resetLocked() // force a fresh connection on the retry
	}
	return fmt.Errorf("publish %s to rabbitmq failed after retry", eventType)
}

// Close releases the broker connection, if one was opened.
func (p *RabbitMQPublisher) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resetLocked()
}
