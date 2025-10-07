namespace Test.Server.SfsArchive.Models
{
    public class ConfigurationOptions
    {
        public string SfsArchiveUrl { get; set; } = "http://localhost:7186/api/";
        public string Hostname { get; set; } = "localhost";
        public int Port { get; set; } = 8000;
        
    }
}
