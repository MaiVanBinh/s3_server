using S3ServerLibrary;
using S3ServerLibrary.S3Objects;
using System;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Net.Http;
using Newtonsoft.Json;

namespace Test.Server.SfsArchive.Services
{
    public class BucketService
    {
        public BucketService()
        {
        }

        public async Task<ListAllMyBucketsResult> ListBuckets(string accessKey, string secretKey)
        {
            string url = $"{ApiClient.BaseUrl}/list-buckets";
            HttpClient client = ApiClient.CreateHttpClient(accessKey, secretKey);
            var listBuckets = await client.GetAsync(url);
            listBuckets.EnsureSuccessStatusCode();
            var json = await listBuckets.Content.ReadAsStringAsync();
            return JsonConvert.DeserializeObject<ListAllMyBucketsResult>(json);
        }
    }
}
