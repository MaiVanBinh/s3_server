namespace S3ServerLibrary
{

    using System;
    using System.Collections.Specialized;
    using System.Linq;
    using System.Security.Cryptography;
    using System.Text;
    using System.Web;
    using S3ServerLibrary;

    public static class AwsV4Verifier
    {
        // RFC3986 safe enc: Uri.EscapeDataString then small adjustments
        private static string UrlEncodeRfc3986(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";
            return Uri.EscapeDataString(input)
                     .Replace("%7E", "~")
                     .Replace("%2F", "/");
        }

        private static byte[] HmacSha256Bytes(byte[] key, string data)
        {
            using var h = new HMACSHA256(key);
            return h.ComputeHash(Encoding.UTF8.GetBytes(data));
        }

        private static string ToHex(byte[] b) => BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();

        public static bool VerifySignature(S3Context s3ctx, string secretKey, out string details)
        {
            details = "";
            try
            {
                // 1) get Authorization header and SignedHeaders
                var auth = s3ctx.Http.Request.Headers.Get("Authorization") ?? "";
                if (!auth.StartsWith("AWS4-HMAC-SHA256", StringComparison.OrdinalIgnoreCase))
                {
                    details = "Authorization missing or not AWS4-HMAC-SHA256";
                    return false;
                }

                // parse credential to get region/service if needed
                // Authorization contains "Credential=AKID/DATE/REGION/SERVICE/aws4_request,..."
                var credPart = "";
                var signedHeadersPart = "";
                var signaturePart = "";
                var authSegments = auth.Split(',');
                foreach (var seg in authSegments)
                {
                    if (seg.Contains("Credential=")) credPart = seg.Trim();
                    if (seg.Contains("SignedHeaders=")) signedHeadersPart = seg.Trim();
                    if (seg.Contains("Signature=")) signaturePart = seg.Trim();
                }
                string credential = credPart.Replace("Credential=", "").Trim();
                string[] credPieces = credential.Split('/');
                string accessKey = credPieces.Length > 0 ? credPieces[0] : s3ctx.Request.AccessKey;
                string region = credPieces.Length > 2 ? credPieces[2] : s3ctx.Request.Region ?? "us-east-1";
                string service = credPieces.Length > 3 ? credPieces[3] : "s3";

                string signedHeadersList = signedHeadersPart.Replace("SignedHeaders=", "").Trim();
                var signedHeaders = signedHeadersList.Split(';').Select(x => x.ToLowerInvariant()).ToArray();

                // 2) normalize headers (lowercase keys), trim spaces, collapse sequential spaces to single
                var normalized = new NameValueCollection(StringComparer.OrdinalIgnoreCase);
                foreach (var key in s3ctx.Http.Request.Headers.AllKeys)
                {
                    var lower = key.ToLowerInvariant();
                    // combine multiple values into single comma separated as header string
                    var value = s3ctx.Http.Request.Headers.Get(key) ?? "";
                    // collapse whitespace per AWS canonicalization (trim and replace sequential spaces with single)
                    var normVal = string.Join(" ", value.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)).Trim();
                    normalized[lower] = normVal;
                }
                // ensure host present
                if (normalized["host"] == null)
                {
                    normalized["host"] = s3ctx.Http.Request.Url.Host;
                }

                // 3) build canonical headers using only signedHeaders in given order
                var canonicalHeadersSb = new StringBuilder();
                foreach (var h in signedHeaders)
                {
                    var v = normalized[h] ?? "";
                    canonicalHeadersSb.Append(h).Append(':').Append(v).Append('\n');
                }
                var canonicalHeaders = canonicalHeadersSb.ToString();
                var signedHeadersString = string.Join(";", signedHeaders);

                // 4) canonical URI (path) and canonical query string (sorted & encoded)
                var uri = s3ctx.Http.Request.Url; // WatsonWebserver Url object
                string canonicalUri = string.IsNullOrEmpty(uri.RawWithoutQuery) ? "/" : uri.RawWithoutQuery; // should be path only
                                                                                                             // canonicalize query
                var query = s3ctx.Http.Request.Url.Parameters; // if not available, use Request.Query
                string canonicalQuery = "";
                if (s3ctx.Http.Request.Url.Parameters != null && s3ctx.Http.Request.Url.Parameters.Count > 0)
                {
                    var pairs = s3ctx.Http.Request.Url.Parameters.AllKeys
                        .OrderBy(k => k, StringComparer.Ordinal)
                        .SelectMany(key => s3ctx.Http.Request.Url.Parameters.GetValues(key)
                            .Select(value => new { k = UrlEncodeRfc3986(key), v = UrlEncodeRfc3986(value) }))
                        .Select(p => $"{p.k}={p.v}");
                    canonicalQuery = string.Join("&", pairs);
                }

                // 5) payload hash
                var payloadBytes = s3ctx.Http.Request.DataAsBytes ?? Array.Empty<byte>();
                string payloadHashHex;
                if (!string.IsNullOrEmpty(normalized["x-amz-content-sha256"]))
                {
                    payloadHashHex = normalized["x-amz-content-sha256"];
                }
                else
                {
                    using var sha = SHA256.Create();
                    payloadHashHex = ToHex(sha.ComputeHash(payloadBytes));
                }

                // 6) build canonical request
                var canonicalRequest = new StringBuilder();
                canonicalRequest.Append(s3ctx.Http.Request.Method.ToString().ToUpperInvariant()).Append('\n');
                canonicalRequest.Append(canonicalUri).Append('\n');
                canonicalRequest.Append(canonicalQuery).Append('\n');
                canonicalRequest.Append(canonicalHeaders).Append('\n');
                canonicalRequest.Append(signedHeadersString).Append('\n');
                canonicalRequest.Append(payloadHashHex);

                var canonicalRequestStr = canonicalRequest.ToString();

                // 7) string to sign
                var amzDate = normalized["x-amz-date"] ?? normalized["x-amz-date".ToLower()];
                if (string.IsNullOrEmpty(amzDate))
                {
                    details = "Missing x-amz-date header";
                    return false;
                }
                var dateStamp = amzDate.Substring(0, 8);
                using var sha256 = SHA256.Create();
                var canonicalRequestHash = ToHex(sha256.ComputeHash(Encoding.UTF8.GetBytes(canonicalRequestStr)));
                var credentialScope = $"{dateStamp}/{region}/{service}/aws4_request";
                var stringToSign = new StringBuilder();
                stringToSign.Append("AWS4-HMAC-SHA256").Append('\n');
                stringToSign.Append(amzDate).Append('\n');
                stringToSign.Append(credentialScope).Append('\n');
                stringToSign.Append(canonicalRequestHash);

                // 8) derive signing key
                var kSecret = Encoding.UTF8.GetBytes("AWS4" + secretKey);
                var kDate = HmacSha256Bytes(kSecret, dateStamp);
                var kRegion = HmacSha256Bytes(kDate, region);
                var kService = HmacSha256Bytes(kRegion, service);
                var kSigning = HmacSha256Bytes(kService, "aws4_request");

                // 9) compute signature
                var signatureBytes = HmacSha256Bytes(kSigning, stringToSign.ToString());
                var computedSignature = ToHex(signatureBytes);

                // 10) get client signature
                var clientSig = signaturePart.Replace("Signature=", "").Trim();

                // Build details log
                var sb = new StringBuilder();
                sb.AppendLine("=== SIGV4 VERIFY DETAILS ===");
                sb.AppendLine($"AccessKey (parsed): {accessKey}");
                sb.AppendLine($"Region: {region}, Service: {service}");
                sb.AppendLine($"AMZ-Date: {amzDate}");
                sb.AppendLine("CanonicalRequest:");
                sb.AppendLine(canonicalRequestStr);
                sb.AppendLine("StringToSign:");
                sb.AppendLine(stringToSign.ToString());
                sb.AppendLine($"ComputedSignature: {computedSignature}");
                sb.AppendLine($"ClientSignature  : {clientSig}");
                details = sb.ToString();

                return string.Equals(computedSignature, clientSig, StringComparison.OrdinalIgnoreCase);
            }
            catch (Exception ex)
            {
                details = "Exception in VerifySignature: " + ex.ToString();
                return false;
            }
        }
    }
}