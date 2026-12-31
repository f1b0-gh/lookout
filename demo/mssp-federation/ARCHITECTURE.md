# Federated triage example architecture

Analysts need to compare alerts across customers without treating every database as one local dataset. This demo brings together authorized views through a rendezvous relay.

## How it works

The federation script sets up the participants. The beneficiary requests data from the published views. The receiver check exercises the HTTP end of the path.

## State and failure handling

Each customer controls its materialized views. A relay or receiver failure makes the result incomplete. Missing replies cannot establish that a customer has no alerts.

## Source

- [federation.py](federation.py)
- [beneficiary.py](beneficiary.py)
- [check_receiver.py](check_receiver.py)
- [FEDERATION.md](FEDERATION.md)
- [pyproject.toml](pyproject.toml)
