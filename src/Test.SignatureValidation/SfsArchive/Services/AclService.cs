using S3ServerLibrary.S3Objects;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace Test.Server.SfsArchive.Services
{
    public class AclService
    {
        private readonly Owner _owner = new Owner("admin", "Administrator");
        private readonly Grantee _grantee = new Grantee("admin", "Administrator", null, "CanonicalUser", "admin@admin.com");

        public async Task<AccessControlPolicy> GetAcl(string bucketOrKey)
        {
            Console.WriteLine($"GetAcl: {bucketOrKey}");
            var acl = new AccessControlList(new List<Grant> { new Grant(_grantee, PermissionEnum.FullControl) });
            return new AccessControlPolicy(_owner, acl);
        }

        public async Task WriteAcl(string bucketOrKey, AccessControlPolicy policy)
        {
            Console.WriteLine($"WriteAcl: {bucketOrKey}");
            // mock save
        }
    }
}
