from datetime import datetime, timedelta
import copy

from tsp_registry import TokenServiceProvider, FundingCard, TokenPolicy
from agent_identity import AIAgent
from merchant import Merchant

def run_simulation():
    print("="*80)
    print("      CYBERSECURITY SIMULATION: AGENTIC PAYMENT TOKENIZATION")
    print("             (Simulation of an agentic payment security model)")
    print("="*80)

    bank_tsp = TokenServiceProvider()
    user_card = FundingCard(
        pan="4111222233334444",
        cardholder_name="Himanshu",
        expiry="12/29",
        cvv="123"
    )
    print(f"\n[User Setup] Owner '{user_card.cardholder_name}' registers their real card: {user_card}")
    card_reference = bank_tsp.register_funding_card(user_card)

    print("\n[Agent Setup] Creating AI Agents with secure asymmetric key pairs...")
    travel_agent = AIAgent("TravelAgentBob")
    coffee_agent = AIAgent("CoffeeBot")
    malicious_agent = AIAgent("HackerBot")

    travel_policy = TokenPolicy(
        max_transaction_amount=500.00,
        lifetime_budget=1000.00,
        allowed_merchants=["Expedia"],
        expiration_date=datetime.utcnow() + timedelta(days=30)
    )
    coffee_policy = TokenPolicy(
        max_transaction_amount=15.00,
        lifetime_budget=50.00,
        allowed_merchants=None,
        expiration_date=datetime.utcnow() + timedelta(days=30)
    )
    print("\n[Token Provisioning] Requesting restricted tokens from TSP...")
    
    travel_token = bank_tsp.provision_token(
        card_id=card_reference,
        agent_name=travel_agent.name,
        agent_public_key=travel_agent.public_key_bytes,
        policy=travel_policy
    )
    travel_agent.receive_token(travel_token)
    coffee_token = bank_tsp.provision_token(
        card_id=card_reference,
        agent_name=coffee_agent.name,
        agent_public_key=coffee_agent.public_key_bytes,
        policy=coffee_policy
    )
    coffee_agent.receive_token(coffee_token)

    #merchants
    expedia = Merchant(merchant_id="Expedia", tsp_registry=bank_tsp)
    starbucks = Merchant(merchant_id="Starbucks", tsp_registry=bank_tsp)

    #-------------------------------------------------SIMULATION CASES------------------------------------------------------
    #CASE 1: Successful Authorized Payment
    # TravelAgentBob spends $350 at Expedia (Allowed merchant, under limits)
    print("\n" + "#" * 60)
    print("SCENARIO 1: Authorized Standard Payment")
    print("#" * 60)
    success = expedia.process_checkout(travel_agent, amount=350.00)
    print(f"Checkout Result: {success}")

    #CASE 2: Policy Breach - Single Transaction Limit
    # TravelAgentBob tries to spend $600 at Expedia (Max limit is $500)
    print("\n" + "#" * 60)
    print("SCENARIO 2: Policy Breach (Single Transaction Limit)")
    print("#" * 60)
    success = expedia.process_checkout(travel_agent, amount=600.00)
    print(f"Checkout Result: {success}")

    #CASE 3: Policy Breach - Merchant Restriction
    # TravelAgentBob tries to buy coffee for $4.50 at Starbucks (Only Expedia allowed)
    print("\n" + "#" * 60)
    print("SCENARIO 3: Policy Breach (Merchant Restriction)")
    print("#" * 60)
    success = starbucks.process_checkout(travel_agent, amount=4.50)
    print(f"Checkout Result: {success}")

    #CASE 4: Security Breach - Stolen/Wrong Token Usage
    # HackerBot steals CoffeeBot's token and tries to sign a transaction with its own key
    print("\n" + "#" * 60)
    print("SCENARIO 4: Security Attack (Stolen Token / Signature Bypass)")
    print("#" * 60)
    # Hacker steals CoffeeBot's active token:
    malicious_agent.receive_token(coffee_token)
    print(f"[Attack] HackerBot is attempting checkout using stolen token: 4111-****-****-{coffee_token[-4:]}")
    # Hacker attempts checkout at Starbucks for $12.00
    success = starbucks.process_checkout(malicious_agent, amount=12.00)
    print(f"Checkout Result: {success}")

    #CASE 5: Security Breach - Cryptographic Replay Attack
    # A hacker eavesdrops, captures the payload, and replays the exact same transaction.
    print("\n" + "#" * 60)
    print("SCENARIO 5: Security Attack (Replay Attack Prevention)")
    print("#" * 60)

    print("[Play] Initiating legitimate coffee checkout...")
    legit_nonce = "abc123xyz"
    legit_timestamp = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    cryptogram = coffee_agent.generate_cryptogram(
        merchant_id="Starbucks",
        amount=8.50,
        nonce=legit_nonce,
        timestamp=legit_timestamp
    )
    payload = {
        "token": coffee_token,
        "merchant_id": "Starbucks",
        "amount": 8.50,
        "nonce": legit_nonce,
        "timestamp": legit_timestamp,
        "cryptogram": cryptogram
    }
    print("[TSP] Authorizing legitimate request...")
    first_auth = bank_tsp.authorize_payment(payload)
    print(f"First Authorization Result: {first_auth}")
    print("\n[Attack] Attacker replays intercepted payload block...")
    replay_auth = bank_tsp.authorize_payment(payload)
    print(f"Replay Authorization Result: {replay_auth}")
    print("\n" + "=" * 80)
    print("               SIMULATION ENDED SUCCESSFULLY")
    print("=" * 80)

if __name__ == "__main__":
    run_simulation()
