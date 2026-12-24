using System.Text.Json.Nodes;

namespace Sli.Server.Ad;

internal static class CertificateTemplateChange
{
    // Origin is stamped by packet admission. Do not infer a source from
    // a display hostname or allow a different registration to complete a pair.
    internal const string Projection = """
        case when event.event_id=5136 and event.method->>'$certificate_template' in ('confirmed','fragment')
             and event.method#>>'{$origin,plugin_id}'='sli.windows.ad-dc'
             and event.method#>>'{$origin,collection_scope_id}'=''
             and nullif(event.method#>>'{$origin,source_instance_id}','') is not null
             and nullif(event.method#>>'{$origin,source_generation}','') is not null
             and event.method#>>'{$origin,log_source_id}' ~ '^[1-9][0-9]*$'
             and event.method#>>'{$origin,installation_id}' ~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
             and event.method#>>'{$origin,installation_id}' <> '00000000-0000-0000-0000-000000000000'
             and event.method#>>'{$origin,agent_id}' ~ '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
             and event.method#>>'{$origin,agent_id}' <> '00000000-0000-0000-0000-000000000000'
             and nullif(btrim(event.method->>'$machine_name'),'') is not null and event.event_record_id>0
             then jsonb_build_array(event.method->'$origin',lower(event.method->>'$machine_name')) end as template_origin,
        case when event.event_id=5136 then event.method->>'$certificate_template' end as template_marker
        """;

    // Count all records in the authorized period before applying optional
    // filters. A third fragment, an unknown operation or reversed native
    // order must not be presented as a replacement.
    internal const string Pairs = """
        union all
        select min(event_db_id) filter(where op_type='%%14675') as side_id,
               min(event_db_id) filter(where op_type='%%14674') as main_id,
               null::text as old_value,
               null::text as new_value
        from candidates
        where exists(select 1 from candidates where template_origin is not null)
          and event_id=5136 and op_correlation is not null and op_object_guid is not null and object_field is not null
        group by domain_id,server_id,op_correlation,op_object_guid,object_field
        having count(*)=2 and bool_and(matches_filter is true and template_marker is not distinct from 'confirmed'
            and template_origin is not null and initiator_key is not null)
          and count(distinct initiator_key)=1 and count(distinct template_origin)=1
          and min(event_record_id) filter(where op_type='%%14675')<min(event_record_id) filter(where op_type='%%14674')
          and min(time_created_utc) filter(where op_type='%%14675')<=min(time_created_utc) filter(where op_type='%%14674')
        """;

    internal static JsonObject Describe(JsonObject row, JsonObject fields)
    {
        string attribute = AdJson.Text(fields, "AttributeLDAPDisplayName")?.ToLowerInvariant() switch
        {
            "mspki-certificate-name-flag" => "subject_name",
            "mspki-enrollment-flag" => "enrollment",
            "pkiextendedkeyusage" => "usage",
            "ntsecuritydescriptor" => "security",
            "displayname" => "display_name",
            "description" => "description",
            "revision" => "revision",
            null or "" => "unknown",
            _ => "other"
        };
        return new()
        {
            ["state"] = "observed", ["kind"] = "certificate_template",
            ["template_attribute"] = attribute,
            ["operation"] = row["directory_pair"]?.GetValue<bool>() == true ? "pair"
                : AdJson.Text(fields,"OperationType") switch
                {
                    "%%14675" => "removed",
                    "%%14674" => "added",
                    _ => "fragment"
                }
        };
    }
}
