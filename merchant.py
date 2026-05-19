import secrets
from datetime import datetime

class Merchant:
    """
    Simulates a merchant payment gateway (like Amazon or Expedia).
    It manages the checkout process, generates challenges (nonces), 
    requests cryptograms from the paying AI Agent, and submits authorizations to the TSP.
    """
    def __init__(self, merchant_id: str, tsp_registry):
        self.merchant_id = merchant_id
        self.tsp_registry = tsp_registry
    def process_checkout(self, agent, amount: float) -> bool:
        """
        Main entry point for payment processing.
        Initiates a challenge-response checkout flow with the agent,
        and submits the transaction details to the Token Service Provider (TSP).
        """
        print(f"\n[Merchant '{self.merchant_id}'] Starting checkout request for ${amount} from Agent '{agent.name}'")
        if not agent.token:
            print(f"[Merchant '{self.merchant_id}'] Transaction Declined: Agent has no payment token.")
            return False
        nonce=secrets.token_hex(8)
        timestamp=datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"[Merchant '{self.merchant_id}' Generated Challenge: Nonce='{nonce}', timestamp={timestamp}")

        try:
            cryptogram=agent.generate_cryptogram(merchant_id=self.merchant_id, amount=amount, nonce=nonce, timestamp=timestamp)
        except Exception as e:
            print(f"[Merchant '{self.merchant_id}'] Error generating cryptogram from agent: {e}")
            return False
        
        payment_payload={
            "token": agent.token,
            "merchant_id":self.merchant_id,
            "amount":amount,
            "nonce":nonce,
            "timestamp":timestamp,
            "cryptogram":cryptogram
        }

        print(f"[Merchant '{self.merchant_id}'] Submitting authorization request to TSP...")

        auth_approved = self.tsp_registry.authorize_payment(payment_payload)

        if auth_approved:
            print(f"[Merchant '{self.merchant_id}'] Transactioin APPROVED! Order confirmed.")
            return True
        else:
            print(f"[Merchant '{self.merchant_id}'] Transaction DECLINED by bank network.")
            return False
            
