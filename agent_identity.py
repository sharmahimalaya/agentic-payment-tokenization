import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

class AIAgent:
    """
    Represents an AI Agent (e.g., 'TravelAgentBob') that can perform
    purchases on behalf of a user using its own cryptographic keys.
    """
    def __init__(self, name: str):
        self.name=name
        self.token=None
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key=self._private_key.public_key()
        self.public_key_bytes= public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)

    def receive_token(self, token: str):
        """
        Securely assigns the TSP-issued token (DPAN) to this agent.
        """
        self.token=token
        print(f"[{self.name}] Securely stored new Payment Token: 4111-****-****-{token[-4:]}")
    
    def generate_cryptogram(self, merchant_id: str, amount: float, nonce: str, timestamp: str) -> bytes:
        """
        Generates a dynamic payment cryptogram by cryptographically signing 
        the details of the transaction using the Agent's private key.
        """
        if not self.token: 
            raise ValueError(f"Agent '{self.name}' has no assigned payment token!")
        tx_data = {
            "token": self.token,
            "merchant_id": merchant_id,
            "amount": amount,
            "nonce": nonce,
            "timestamp": timestamp
        }
        tx_string = json.dumps(tx_data, sort_keys=True)
        cryptogram = self._private_key.sign(tx_string.encode('utf-8'), padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
        print(f"[{self.name}] Generated dynamic payment cryptogram for ${amount} at {merchant_id}")
        return cryptogram

    def __repr__(self):
        token_status=f"TKN-****_****_{self.token[-4:]}" if self.token else "NO_TOKEN"
        return f"AIAgent(Name = {self.name}, Status={token_status})"

