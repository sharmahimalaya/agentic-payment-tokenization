import json
import secrets
from datetime import datetime
from typing import Dict,List,Optional, Any
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization

class FundingCard:
    """
    Represents the real credit/debit card (PAN) owned by the user.
    This details are vaulted securely inside the TSP and never exposed to agents or merchants.
    """
    def __init__(self,pan: str, cardholder_name: str, expiry: str, cvv: str):
        if not pan.isdigit() or len(pan) != 16:
            raise ValueError("PAN must be 16 digits.")
        self.pan = pan
        self.cardholder_name = cardholder_name
        self.expiry = expiry
        self.cvv = cvv
        self.balance = 5000.0
    
    def __repr__(self):
        masked_pan = f"****-****-****-{self.pan[-4:]}"
        return f"FundingCard({masked_pan}, Owner={self.cardholder_name}, Balance=${self.balance})"

class TokenPolicy:
    """
    Rules and constraints bound to the payment token. 
    The TSP enforces these rules on every transaction request.
    """ 
    def __init__(self, max_transaction_amount: float, lifetime_budget: float, allowed_merchants: Optional[List[str]] = None, expiration_date: Optional[datetime] = None):
        self.max_transaction_amount=max_transaction_amount
        self.lifetime_budget=lifetime_budget
        self.allowed_merchants=allowed_merchants
        self.expiration_date = expiration_date

    def __repr__(self):
        merchants=self.allowed_merchants if self.allowed_merchants else "ANY"
        exp = self.expiration_date.strftime("%Y-%m-%d") if self.expiration_date else "NEVER"
        return (f"Policy(Max=${self.max_transaction_amount},Budget=${self.lifetime_budget}, Merchants={merchants}, Expir={exp})")

class TokenMetadata:
    """
    The secure mapping vault record linking the generated Token (DPAN) 
    back to the real funding card, bound agent identity, policy, and cryptographic credentials.
    """
    def __init__(self, token:str, funding_card: FundingCard, agent_name:str, agent_public_key:bytes, policy:TokenPolicy):
        self.token = token
        self.funding_card=funding_card
        self.agent_name=agent_name
        self.agent_public_key=agent_public_key
        self.policy=policy
        self.status="ACTIVE"
        self.used_nonces=set()

    def __repr__(self):
        masked_token=f"TKN-****-****-{self.token[-4:]}"
        return (f"TokenMetadata(Token={masked_token}, Agent={self.agent_name}, Status={self.status})")

class TokenServiceProvider:
    def __init__(self):
        self.funding_cards: Dict[str, FundingCard] = {}
        self.token_vault: Dict[str, TokenMetadata] = {}
    def register_funding_card(self, card:FundingCard):
        """
        Securely vault a user's real funding card.
        Returns a card reference identifier.
        """
        card_id=f"CARD_REF_{secrets.token_hex(4).upper()}"
        self.funding_cards[card_id] = card
        print(f"[TSP] Registered funding source: {card_id} for {card.cardholder_name}")
        return card_id
    def _generate_valid_dpan(self) ->  str:
        """
        Generates a unique 16-digit credit card number to serve as a Token (DPAN).
        Begins with a specific prefix (e.g., '4111' for VISA-like token representation).
        """
        while True:
            random_part = "".join(str(secrets.randbelow(10))for _ in range(12))
            token_candidate = f"4111{random_part}"
            if token_candidate not in self.token_vault:
                return token_candidate
    def provision_token(self, card_id:str, agent_name: str, agent_public_key: bytes, policy: TokenPolicy) -> str:
        """
        Creates a restricted payment token (DPAN) delegated to a specific agent.
        """
        if card_id not in self.funding_cards:
            raise KeyError("Funding card reference not found in TSP records.")
        
        funding_card = self.funding_cards[card_id]
        token_dpan = self._generate_valid_dpan()

        metadata = TokenMetadata(
            token=token_dpan,
            funding_card=funding_card,
            agent_name=agent_name,
            agent_public_key=agent_public_key,
            policy=policy
        )

        self.token_vault[token_dpan] = metadata
        print(f"[TSP] Provisioned payment token for Agent '{agent_name}' mapped to PAN ending in {funding_card.pan[-4:]}")
        print(f"    Token DPAN: 4111-****-****-{token_dpan[-4: ]}")
        print(f"    Bound Policy: {policy}")

        return token_dpan

    def get_token_metadata(self, token: str) -> Optional[TokenMetadata]:
        """
        Helper method to retrieve token information from the secure vault.
        Only accessible internally by the TSP.
        """
        return self.token_vault.get(token)
    
    def authorize_payment(self, payload: Dict[str, Any]) -> bool:
        """
        The bank verification core. Validates the payment token (DPAN), 
        checks all budget and merchant security policies, prevents replay attacks, 
        and cryptographically verifies the dynamic agent signature (cryptogram).
        """
        token = payload["token"]
        amount = payload["amount"]
        merchant_id = payload["merchant_id"]
        nonce = payload["nonce"]
        timestamp = payload["timestamp"]
        cryptogram = payload["cryptogram"]

        print(f"\n[TSP] Processing authorization request for token ending in {token[-4:]}")
        metadata = self.get_token_metadata(token)
        if not metadata:
            print("[TSP] DECLINED: Token not found in vault database.")
            return False
        
        if metadata.status != "ACTIVE":
            print(f"[TSP] DECLINED: Token status is '{metadata.status}' (not ACTIVE).")
            return False
        policy = metadata.policy
        if amount > policy.lifetime_budget:
            print(f"[TSP] DECLINED: Amount ${amount} exceeds remaining token budget of ${policy.lifetime_budget}")
            return False
        if amount > policy.max_transaction_amount:
            print(f"[TSP] DECLINED: Amount ${amount} exceeds single transaction limit of ${policy.max_transaction_amount}")
            return False
        if policy.allowed_merchants is not None and merchant_id not in policy.allowed_merchants:
            print(f"[TSP] DECLINED: Merchant '{merchant_id}' is not in the allowed list: {policy.allowed_merchants}")
            return False
        if policy.expiration_date and datetime.utcnow() > policy.expiration_date:
            metadata.status = "EXPIRED"
            print(f"[TSP] DECLINED: Token has expired on {policy.expiration_date}")
            return False
        
        funding_card = metadata.funding_card
        if funding_card.balance < amount:
            print(f"[TSP] DECLINED: Insufficient funds on funding source balance (${funding_card.balance})")
            return False
        
        if nonce in metadata.used_nonces:
            print(f"[TSP] SECURITY ALERT - DECLINED: Replay attack detected! None '{nonce}' already used.")
            return False
        tx_data = {
            "token": token,
            "merchant_id": merchant_id,
            "amount": amount,
            "nonce": nonce,
            "timestamp": timestamp
        }
        tx_string = json.dumps(tx_data, sort_keys=True)
        try:
            agent_public_key = serialization.load_pem_public_key(metadata.agent_public_key)
        except Exception as e:
            print(f"[TSP] DECLINED: Failed to load registered agent public key: {e}")
            return False
        
        try:
            agent_public_key.verify(
                cryptogram,
                tx_string.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()), salt_length = padding.PSS.MAX_LENGTH
                ), hashes.SHA256()
            )
        except Exception:
            print("[TSP] SECURITY ALERT - DECLINED: Cryptogram signature mismatch! Token or transaction payload has been altered or signed by an unauthorized key.")
            return False
        
        metadata.used_nonces.add(nonce)
        policy.lifetime_budget -= amount
        funding_card.balance -= amount
        print(f"[TSP] SUCCESS: Cryptogram Verified! Token is authorized.")
        print(f"             Real funding card charged: ${amount:.2f} (New balance: ${funding_card.balance:.2f})")
        print(f"             Token remaining budget: ${policy.lifetime_budget:.2f}")
        return True

