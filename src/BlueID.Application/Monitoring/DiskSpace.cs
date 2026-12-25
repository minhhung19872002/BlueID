using Microsoft.Extensions.Logging;

namespace BlueID.Application.Monitoring;

/// <summary>
/// Contract 1.76 (docs/00 D158, BUG-195): the space left on the disk of this server. PostgreSQL stops when it is full, and with it every sign-in. A
/// container sees the disk that holds Docker's data, which in deploy/docker-compose.yml is the disk of the database too.
/// </summary>
public sealed class DiskSpace(ILogger<DiskSpace> log)
{
    private const long Gigabyte = 1L << 30;

    public sealed record Space(long FreeBytes, long TotalBytes);

    /// <summary>Tests put their own numbers here.</summary>
    public Func<Space> Read { get; set; } = () =>
    {
        var drive = new DriveInfo(Path.GetPathRoot(AppContext.BaseDirectory)!);
        return new Space(drive.AvailableFreeSpace, drive.TotalSize);
    };

    /// <summary>Null when the disk cannot be read.</summary>
    public Space? Now()
    {
        try
        {
            return Read();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            log.LogDebug("The free disk space could not be read: {Error}", e.GetType().Name);
            return null;
        }
    }

    /// <summary>Under a tenth of the disk, but 20 GB are enough on a large one and 2 GB are too little on any.</summary>
    public static bool IsLow(Space s) => s.FreeBytes < Math.Max(2 * Gigabyte, Math.Min(s.TotalBytes / 10, 20 * Gigabyte));
}
