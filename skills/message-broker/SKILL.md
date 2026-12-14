---
name: message-broker
category: cloud
description: Prove unauthorized publish/consume or admin control on an exposed broker.
---

# Exposed message broker

Prove unauthorized publish/consume or admin control on an exposed broker.

## When to use
- Only on authorized in-scope targets and your own test accounts.

## Discovery signals
- Kafka, RabbitMQ, NATS, MQTT management ports.
- Default credentials, anonymous access.

## Chain
1. Identify the broker and auth mode.
2. Connect anonymously/default and list/publish a harmless message.
3. Assess data/control impact.

## Verify
- The broker interaction and message/control obtained.
- State the auth gap and impact.

## Tooling
- Bash with broker CLI clients

## False positives
- A port that speaks the protocol but rejects auth is not exposure.

## Safety
- Harmless messages only; no production disruption.

## Concrete checks
- Ports: Kafka 9092, RabbitMQ 5672/15672, NATS 4222/8222, MQTT 1883/8883; try default/blank credentials and anonymous access.
- CLIs: `kcat -L`, `rabbitmqadmin list queues`, `nats sub`, `mosquitto_sub`.
- Publish/consume only a harmless test message and only if the broker is isolated/test.

## Evidence
- The broker interaction (topics/queues listed, harmless message) and the auth gap.
- Impact on data/control.
