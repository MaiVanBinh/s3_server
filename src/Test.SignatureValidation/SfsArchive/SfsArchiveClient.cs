using System.Net.Http.Json;
using System;
using System.Net.Http;
using System.Threading.Tasks;

namespace SfsArchive
{
    public class SfsArchiveClient
    {
        private readonly HttpClient _http;

        public SfsArchiveClient(string baseUrl, string apiKey)
        {
            _http = new HttpClient { BaseAddress = new Uri(baseUrl) };
            _http.DefaultRequestHeaders.Add("Authorization", $"Bearer {apiKey}");
        }

        public async Task<T?> GetAsync<T>(string url)
        {
            var res = await _http.GetAsync(url);
            res.EnsureSuccessStatusCode();
            return await res.Content.ReadFromJsonAsync<T>();
        }

        public async Task<T?> PostAsync<T>(string url, object body)
        {
            var res = await _http.PostAsJsonAsync(url, body);
            res.EnsureSuccessStatusCode();
            return await res.Content.ReadFromJsonAsync<T>();
        }
    }
}
