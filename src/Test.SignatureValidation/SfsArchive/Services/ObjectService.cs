using S3ServerLibrary;
using S3ServerLibrary.S3Objects;
using System.Text;
using System;
using System.Threading.Tasks;
using System.Collections.Generic;

namespace Test.Server.SfsArchive.Services
{
    public class ObjectService
    {
        private readonly Owner _owner = new Owner("admin", "Administrator");
        private readonly Tag _tag = new Tag("key", "value");

        public async Task<S3Object> GetObject(S3Context ctx)
        {
            Console.WriteLine($"ObjectRead: {ctx.Request.Bucket}/{ctx.Request.Key}");
            return new S3Object(
                ctx.Request.Key,
                "1",
                true,
                DateTime.Now,
                "etag",
                13,
                _owner,
                "Hello world!",
                "text/plain"
            );
        }

        public async Task<ObjectMetadata> ObjectExists(S3Context ctx)
        {
            Console.WriteLine($"ObjectExists: {ctx.Request.Bucket}/{ctx.Request.Key}");
            return new ObjectMetadata(ctx.Request.Key, DateTime.Now, "etag", 13, _owner);
        }

        public async Task<ObjectWriteResponse> WriteObject(S3Context ctx)
        {
            Console.WriteLine($"ObjectWrite: {ctx.Request.Bucket}/{ctx.Request.Key}");
            if (ctx.Request.Chunked)
            {
                while (true)
                {
                    var chunk = await ctx.Request.ReadChunk();
                    Console.WriteLine($"Chunk len={chunk.Length}, Final={chunk.IsFinal}");
                    if (chunk.IsFinal) break;
                }
            }
            else
            {
                Console.WriteLine($"{ctx.Request.ContentLength}: {ctx.Request.DataAsString}");
            }
            return new ObjectWriteResponse { ETag = "etag", VersionId = "1" };
        }

        public async Task DeleteObject(S3Context ctx)
        {
            Console.WriteLine($"ObjectDelete: {ctx.Request.Bucket}/{ctx.Request.Key}");
        }

        public async Task<Tagging> GetObjectTags(S3Context ctx)
        {
            Console.WriteLine($"ObjectReadTags: {ctx.Request.Bucket}/{ctx.Request.Key}");
            return new Tagging(new TagSet(new List<Tag> { _tag }));
        }
    }

    public class ObjectWriteResponse
    {
        public string ETag { get; set; }
        public string VersionId { get; set; }
    }
}
