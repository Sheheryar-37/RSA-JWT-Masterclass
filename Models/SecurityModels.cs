using System.Collections.Generic;

namespace SecurityMasterProject.Models
{
    // The masterclass data structure for JWKS (JSON Web Key Set)
    // This is the standard way to share public keys over an API
    public class JsonWebKeySetModel
    {
        public List<JwkModel> Keys { get; set; } = new List<JwkModel>();
    }

    public class JwkModel
    {
        public string Kid { get; set; } // Key ID: Unique label for this key
        public string Kty { get; set; } // Key Type: e.g., RSA
        public string Alg { get; set; } // Algorithm: e.g., RS256
        public string Use { get; set; } // Usage: e.g., sig (signing)
        public string N { get; set; }   // Modulus: The "Size" of the RSA lock
        public string E { get; set; }   // Exponent: The "Closing Mechanism" of the lock
        public List<string> X5c { get; set; } // X.509 certificate chain
    }

    // Response for our token generation endpoint
    public class TokenResponse
    {
        public string Token { get; set; }
        public string ValidationMethod { get; set; }
    }
}
