using System.Net.Http;
using System.Threading.Tasks;
using Newtonsoft.Json;

public static class ApiClient
{
    private static string _baseUrl = "http://192.168.1.7:7186/api/s3";

    public static void SetBaseUrl(string baseUrl)
    {
        _baseUrl = baseUrl;
    }

    public static string BaseUrl => _baseUrl;

    // set headers x-access-key, x-secret-key return HttpClient
    public static HttpClient CreateHttpClient(string accessKey, string secretKey)
    {
        var client = new HttpClient();
        client.DefaultRequestHeaders.Add("x-access-key", accessKey);
        client.DefaultRequestHeaders.Add("x-secret-key", secretKey);
        return client;
    }

    
}
