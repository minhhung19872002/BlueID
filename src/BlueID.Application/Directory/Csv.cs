using System.Text;

namespace BlueID.Application.Directory;

/// <summary>
/// RFC 4180 CSV for the user import/export (PROMPT 6.3): quoted fields, doubled quotes, line breaks inside quotes,
/// comma or semicolon separator (Excel in many locales writes ';'). Export writes UTF-8 with BOM (Excel) and defuses
/// formula injection: a cell starting with = + - @ tab or CR gets a leading apostrophe (OWASP CSV injection).
/// </summary>
public static class Csv
{
    public static List<List<string>> Parse(string text, int maxRows)
    {
        if (text.Length > 0 && text[0] == '﻿')
        {
            text = text[1..];
        }

        var firstLine = text.Split('\n', 2)[0];
        var sep = firstLine.Count(c => c == ';') > firstLine.Count(c => c == ',') ? ';' : ',';
        var rows = new List<List<string>>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (quoted)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        cell.Append('"');
                        i++;
                    }
                    else
                    {
                        quoted = false;
                    }
                }
                else
                {
                    cell.Append(c);
                }
            }
            else if (c == '"' && cell.Length == 0)
            {
                quoted = true;
            }
            else if (c == sep)
            {
                row.Add(cell.ToString());
                cell.Clear();
            }
            else if (c is '\r' or '\n')
            {
                if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n')
                {
                    i++;
                }

                row.Add(cell.ToString());
                cell.Clear();
                AddRow(rows, row, maxRows);
                row = [];
            }
            else
            {
                cell.Append(c);
            }
        }

        if (quoted)
        {
            throw new Common.AppException(System.Net.HttpStatusCode.BadRequest, "csv_invalid");
        }

        if (cell.Length > 0 || row.Count > 0)
        {
            row.Add(cell.ToString());
            AddRow(rows, row, maxRows);
        }

        return rows;
    }

    private static void AddRow(List<List<string>> rows, List<string> row, int maxRows)
    {
        if (row.Count == 1 && row[0].Length == 0)
        {
            return;
        }

        if (rows.Count >= maxRows + 1)
        {
            throw new Common.AppException(System.Net.HttpStatusCode.BadRequest, "csv_too_many_rows",
                new Dictionary<string, object?> { ["max"] = maxRows });
        }

        rows.Add(row);
    }

    public static string Write(IEnumerable<IReadOnlyList<string?>> rows)
    {
        var sb = new StringBuilder("﻿");
        foreach (var row in rows)
        {
            sb.AppendJoin(',', row.Select(Cell)).Append("\r\n");
        }

        return sb.ToString();
    }

    private static string Cell(string? v)
    {
        v ??= "";
        if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
        {
            v = "'" + v;
        }

        return v.IndexOfAny([',', '"', '\r', '\n', ';']) >= 0 ? "\"" + v.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : v;
    }
}

/// <summary>Fills the look-alike skeletons of people created before they existed (idempotent, at start).</summary>
public static class SkeletonBackfill
{
    public static async Task<int> RunAsync(Infrastructure.Persistence.BlueIdDbContext db, CancellationToken ct)
    {
        var total = 0;
        while (true)
        {
            var batch = await Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.ToListAsync(
                Microsoft.EntityFrameworkCore.EntityFrameworkQueryableExtensions.IgnoreQueryFilters(db.Users)
                    .Where(u => u.UpnSkeleton == "" || u.DisplayNameSkeleton == "").OrderBy(u => u.Id).Take(500), ct);
            if (batch.Count == 0)
            {
                return total;
            }

            foreach (var u in batch)
            {
                u.UpnSkeleton = Infrastructure.Text.Confusables.Skeleton(u.UserPrincipalName);
                u.DisplayNameSkeleton = Infrastructure.Text.Confusables.Skeleton(u.DisplayName);
            }

            await db.SaveChangesAsync(ct);
            db.ChangeTracker.Clear();
            total += batch.Count;
        }
    }
}
