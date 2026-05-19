# Secure Agentic Payment Tokenization Simulation
> An implementation of EMVCo & Mastercard Agent Pay-style payment tokenization, bound by fine-grained cryptographic rules, asymmetric keypairs, and real-time transaction validations for AI Agents.

---

## 📖 Overview

In a world populated by autonomous AI agents (conducting bookings, buying cloud API credits, managing supplies, etc.), granting an agent direct access to a standard primary credit card account number (PAN) is a **major security vulnerability**. If the agent is compromised or its budget is breached, the parent account is fully exposed.

This project simulates **Agentic Payment Tokenization**. It mirrors the **Mastercard Agent Pay** concept, which bridges the gap between secure banking vaults and autonomous agent agents:
1. **Surrogate Tokens (DPAN):** Agents only receive 16-digit surrogate payment numbers that cannot be reverse-engineered.
2. **Restricted Policies:** Tokens are bound by hard parameters enforced at the bank level (e.g., maximum transaction amount, allowed merchant lists, and lifetime budgets).
3. **Asymmetric Signatures (Cryptograms):** Every transaction must be signed using an agent's private key. The bank dynamically validates this signature using the agent's public key registered in its secure vault.
4. **Anti-Replay Protections:** Every checkout request generates a dynamic, single-use `nonce` and timestamp, making transaction interception and replay attacks mathematically impossible.

---

## 📐 Architecture & Transaction Flow

The transaction flow follows a zero-trust model:

```mermaid
sequenceDiagram
    autonumber
    actor User as Card Owner
    participant Agent as AI Agent (Client)
    participant Merchant as E-commerce Gateway
    participant TSP as Bank Network (TSP Registry)

    User->>TSP: Vaults real card (PAN) & registers Agent's Public Key
    TSP-->>User: Returns secure token (DPAN) bound to strict policies
    User->>Agent: Provisions DPAN & private key
    
    Note over Agent, Merchant: Checkout Process Starts
    Agent->>Merchant: Requests checkout with DPAN
    Merchant->>Merchant: Generates secure challenge (Nonce + Timestamp)
    Merchant-->>Agent: Sends challenge
    Agent->>Agent: Signs transaction payload with Private Key
    Agent-->>Merchant: Returns Cryptogram Signature
    
    Merchant->>TSP: Submits Authorization Payload (DPAN + Payload + Cryptogram)
    TSP->>TSP: Verifies status, policies, nonces, and public key signature
    TSP-->>Merchant: Approved (Settled on real card) / Declined
    Merchant-->>Agent: Confirms Order / Rejects
```

---

## 📂 Codebase Structure

All components are located inside the `tokenisation_verification/` directory:

```text
cybersec/
│
├── tokenisation_verification/
│   ├── tsp_registry.py    # The Bank Network (token vault, policy checker, validation engine)
│   ├── agent_identity.py  # The AI Agent (RSA key pair manager, dynamic cryptographic signer)
│   ├── merchant.py        # The E-commerce merchant (challenge builder & gateway)
│   └── simulate.py        # The Playground Simulation script (runs 5 test cases)
│
├── .gitignore             # Standard Python ignore settings
└── README.md              # Project documentation (this file)
```

---

## 🛡️ Security Mechanisms Explained

### 1. Asymmetric Cryptography
* Inside `agent_identity.py`, each AI Agent generates an **RSA-2048 keypair**.
* The **Public Key** is serialized into standard PEM bytes and registered in the bank's secure TSP vault during provisioning.
* The **Private Key** never leaves the agent's local secure enclave. All signatures use `RSA-PSS` (Probabilistic Signature Scheme) padding and a `SHA-256` hashing function for maximum resilience.

### 2. Multi-Rule Rules Engine
The TSP doesn't just verify keys; it acts as an automated firewall protecting your funds:
* **Allowed Merchants:** Blocks the token from being used at unauthorized storefronts (e.g. preventing a travel booking bot from spending money at a gambling site).
* **Lifetime Budget:** Tracks and decrements remaining token capacity, blocking purchases when depleted.
* **Single Transaction Limit:** Stops compromised or buggy bots from making massive single-shot purchases.

### 3. Replay Protection (Nonces)
To prevent network eavesdroppers from capturing a payment cryptogram and resending it to the bank to double-charge, each transaction is linked to a secure cryptographic random identifier (`nonce`). The bank records all nonces in a ledger (`used_nonces`). If a nonce is ever re-used, the bank immediately flags and declines the transaction as a **Replay Attack**.

---

## 🚀 Quick Start & Execution

### Prerequisites
Make sure you have `cryptography` installed in your Python environment:
```bash
pip install cryptography
```

### Running the Simulator
To execute all 5 cybersecurity test cases (Normal Payment, Single Limit Breach, Merchant Breach, Stolen Token Attack, and Replay Attack), run the following from the root directory:

```bash
python tokenisation_verification/simulate.py
```

---

## 📊 Simulated Scenarios & Expected Outcomes

When you run `simulate.py`, you will see five distinct tests executed:

1. **Authorized Standard Payment:** `TravelAgentBob` spends $350 at Expedia. *(Result: APPROVED & Settled)*
2. **Limit Policy Breach:** `TravelAgentBob` tries to spend $600 at Expedia (his limit is $500). *(Result: DECLINED by rules engine)*
3. **Merchant Policy Breach:** `TravelAgentBob` tries to pay Starbucks. *(Result: DECLINED by whitelist check)*
4. **Stolen Token Attack:** `HackerBot` steals CoffeeBot's active token and tries to sign a transaction with his own keys. *(Result: DECLINED - Signature mismatch alert)*
5. **Replay Attack:** An attacker intercepts CoffeeBot's successful Starbucks payload and replays it a second later. *(Result: DECLINED - Replay alert triggered)*
