---
layout: "zscaler"
page_title: "Release Notes"
description: |-
  The Zscaler Terraformer Tool Release Notes
---
# Zscaler Terraformer: Release Notes

## USAGE

Track all Zscaler Terraformer Tool releases. New resources, features, and bug fixes will be tracked here.

---

``Last updated: v2.1.24``

---

## 2.1.24 (December 22, 2026)


### Notes

- Release date: (December 22, 2026)
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #437](https://github.com/zscaler/zscaler-terraformer/pull/437) - Fixed `zia_file_type_categories` data source generation for `file_types` string enum attributes (e.g. `zia_file_type_control_rules`). The generated `datasource.tf` now correctly emits `data "zia_file_type_categories"` blocks with `name` lookup for string enum values like `FTCATEGORY_TAR`.
- [PR #437](https://github.com/zscaler/zscaler-terraformer/pull/437) - Removed `zia_device_groups` from `queryByNameDataSources` allowlist to prevent `terraform plan` failures when pseudo groups (e.g. `Learning Pending`) are referenced. Requires SDK update to `zscaler-sdk-go` with optional `includePseudoGroups` query parameter support.

## 2.1.23 (December 1, 2026)


### Notes

- Release date: (December 1, 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #433](https://github.com/zscaler/zscaler-terraformer/pull/433) - Upgraded to Zscaler SDK GO v3.8.63

## 2.1.22 (August, 12 2026)


### Notes

- Release date: (August, 12 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #416](https://github.com/zscaler/zscaler-terraformer/pull/416) - Fixed attribute `excluded_users` mispell on ZIA `zia_dlp_web_rules`

## 2.1.21 (August, 4 2026)


### Notes

- Release date: (August, 4 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #414](https://github.com/zscaler/zscaler-terraformer/pull/414) - Fixed ZIA `zia_dlp_web_rules` nested attribute conversions to auto-generate data sources with name lookup.

## 2.1.20 (July, 24 2026)


### Notes

- Release date: (July, 24 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #412](https://github.com/zscaler/zscaler-terraformer/pull/412) - Upgraded to [Zscaler-SDK-GO v3.8.42](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.8.42)

## **🐛 Bug Fixes**

- [PR #412](https://github.com/zscaler/zscaler-terraformer/pull/412) - `zpa_application_segment_browser_access`/`zpa_application_segment_inspection`: the `certificate_id` attribute (within `clientless_apps`/`apps_config`) is now mapped to a `zpa_ba_certificate` data source reference instead of the raw numeric ID. Single-value ID attributes (e.g. `certificate_id`, `segment_group_id`, `banner_id`) now resolve to their corresponding data source or imported resource references during generation.
- [PR #412](https://github.com/zscaler/zscaler-terraformer/pull/412) - ZPA and ZIA data sources in the generated `datasource.tf` (e.g. `zpa_server_group`, `zpa_segment_group`, `zpa_ba_certificate`, `zia_location_management`, `zia_firewall_filtering_ip_source_groups`, `zia_rule_labels`) are now queried by `name` instead of the raw numeric `id`, with a fallback to `id` when the name is unavailable or ambiguous.
- [PR #412](https://github.com/zscaler/zscaler-terraformer/pull/412) - Nested blocks no longer emit empty-string attributes (e.g. `zpa_application_segment_browser_access` `clientless_apps.ext_domain`/`ext_label`); optional attributes with empty values are omitted from the generated HCL instead of being written as `= ""`.

## 2.1.19 (July, 22 2026)


### Notes

- Release date: (July, 22 2026)
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #411](https://github.com/zscaler/zscaler-terraformer/pull/411) - `zpa_provisioning_key`: the computed `provisioning_key` attribute is no longer written to the generated HCL, preventing `Value for unconfigurable attribute` errors during `terraform plan`/`apply`.
- [PR #411](https://github.com/zscaler/zscaler-terraformer/pull/411) - `zpa_server_group`: the `servers` attribute is now emitted as a single block with an `id` list (matching `app_connector_groups`) instead of a repeated `servers` block per entry.
- [PR #411](https://github.com/zscaler/zscaler-terraformer/pull/411) - `zpa_application_segment_pra`/`zpa_application_segment_inspection`: the non-configurable `enabled` attribute is no longer written within the `common_apps_dto.apps_config` block.
- [PR #411](https://github.com/zscaler/zscaler-terraformer/pull/411) - `zpa_application_segment`/`zpa_application_segment_inspection`: the `policy_style` attribute is now generated as a bool (`DUAL_POLICY_EVAL` -> `true`, `NONE` -> `false`) to match the provider schema, instead of the raw API string.
- [PR #411](https://github.com/zscaler/zscaler-terraformer/pull/411) - Fixed CLI version reporting: release builds now stamp the correct version at link time via `ldflags`, so `zscaler-terraformer --version` and `zscaler-terraformer version` report the installed release instead of a stale hardcoded value.

## 2.1.18 (July, 20 2026)


### Notes

- Release date: (July, 20 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #410](https://github.com/zscaler/zscaler-terraformer/pull/410) - Upgraded to [Zscaler-SDK-GO v3.8.41](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.8.41)


## 2.1.17 (July, 8 2026)


### Notes

- Release date: (July, 8 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #405](https://github.com/zscaler/zscaler-terraformer/pull/405) - Added support for the ZIA resources `zia_http_header_action_profile` and `zia_http_header_profile`
- [PR #405](https://github.com/zscaler/zscaler-terraformer/pull/405) - `zia_firewall_dns_rule`: predefined/system rules with a non-positive `order` (order <= 0) are now skipped during import and generation. The behavior is centrally configurable for other rule-based resources.

## 2.1.16 (April, 3 2026)


### Notes

- Release date: (April, 13 2026)
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #396](https://github.com/zscaler/zscaler-terraformer/pull/396) - Updated to Zscaler SDK GO v3.8.30 and GO v1.25.x

## 2.1.15 (April, 3 2026)


### Notes

- Release date: (April, 3 2026)
- Supported Terraform version: **v1.x.x**

## **Enhancements**

- [PR #394](https://github.com/zscaler/zscaler-terraformer/pull/394) - Improved data source generation: `zia_user_management` names now have email suffixes stripped (e.g., `"Name(email@domain.com)"` → `"Name"`), `zia_file_type_categories` uses `name` + `enums` instead of `id`, and `zia_virtual_service_edge_cluster` uses `name` instead of `id` for better readability and API compatibility

## **🐛 Bug Fixes**

- [PR #395](https://github.com/zscaler/zscaler-terraformer/pull/395) - `zia_url_filtering_rules`: When `url_categories` is empty or not returned by the API, the generated HCL now includes `url_categories = ["ANY"]` to match the Terraform provider's Read behavior, preventing state drift on certain tenants where the API returns `["ANY"]` as a default

## 2.1.14 (March, 23 2026)


### Notes

- Release date: (March, 23  2026)
**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #391](https://github.com/zscaler/zscaler-terraformer/pull/391) - `zia_dlp_web_rules`: nested API `subRules` are flattened into separate top-level resources with `parent_rule` set to the parent rule ID (no longer emitted as a nested `sub_rules` block with IDs only).
- [PR #391](https://github.com/zscaler/zscaler-terraformer/pull/391) - `zia_dlp_web_rules`: `parent_rule` / `parent_id` values are written as decimal integers in generated HCL to avoid scientific notation from JSON unmarshaling.
- [PR #391](https://github.com/zscaler/zscaler-terraformer/pull/391) - `zia_dlp_web_rules`: same flattening and ID formatting applied in both generate and import flows.

## 2.1.13 (March, 18 2026)


### Notes

- Release date: (March, 18  2026)
**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #389](https://github.com/zscaler/zscaler-terraformer/pull/389) - Added new nested attribute `file_type_categories` to `zia_dlp_web_rules`


- [PR #389](https://github.com/zscaler/zscaler-terraformer/pull/389) - Upgraded to [Zscaler SDK GO v3.8.28](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.8.28)

## 2.1.12 (March, 18 2026)


### Notes

- Release date: (March, 18  2026)
**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #388](https://github.com/zscaler/zscaler-terraformer/pull/388) - Added new nested attribute `file_type_categories` to `zia_dlp_web_rules`


- [PR #388](https://github.com/zscaler/zscaler-terraformer/pull/388) - Upgraded to [Zscaler SDK GO v3.8.28](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.8.28)

## 2.1.11 (March, 16 2026)


### Notes

- Release date: (February, 16 2026)
**
- Supported Terraform version: **v1.x.x**

## **🎉 New Features**

- [PR #386](https://github.com/zscaler/zscaler-terraformer/pull/386) - Added support for `zia_cloud_app_control_rule` resource with composite import ID format `rule_type:rule_id`, API rule type iteration, and proper handling of `tenancy_profile_ids`/`cloud_app_instances` blocks

## 2.1.10 (February, 16 2026)


### Notes

- Release date: (February, 16 2026)
**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #377](https://github.com/zscaler/zscaler-terraformer/pull/377) - Upgraded to Go SDK v3.8.20
- [PR #377](https://github.com/zscaler/zscaler-terraformer/pull/377) - Fixed incorrect data source mapping in the resource `zpa_policy_access_rule`

## 2.1.9 (February, 10 2026)

### Notes

- Release date: **(February, 10 2026)**
- Supported Terraform version: **v1.x.x**

### Enhancements

- [PR #374](https://github.com/zscaler/zscaler-terraformer/pull/374) - Upgraded to Go SDK v3.8.18
- [PR #374](https://github.com/zscaler/zscaler-terraformer/pull/374) - Improved data source generation to query by `name` instead of `id` for ZIA referenced resources (`zia_group_management`, `zia_department_management`, `zia_user_management`, `zia_location_groups`, `zia_device_groups`, `zia_devices`, `zia_cloud_browser_isolation_profile`, `zia_firewall_filtering_time_window`, `zia_firewall_filtering_network_service`) for better readability

## 2.1.8 (January, 29 2025)

### Notes

- Release date: **(January, 29 2025)**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #371](https://github.com/zscaler/zscaler-terraformer/pull/371) - Upgraded to Go SDK v3.8.15
- [PR #371](https://github.com/zscaler/zscaler-terraformer/pull/371) - Removed default rule exclusion from the import logic for the resource `zia_firewall_filtering_network_application_groups`

## 2.1.7 (January, 19 2025)

### Notes

- Release date: **(January 2025)**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #369](https://github.com/zscaler/zscaler-terraformer/pull/369) - Upgraded to Go SDK v3.8.12

## 2.1.6 (December, 9 2025)

### Notes

- Release date: **(December, 9 2025)**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**

- [PR #361](https://github.com/zscaler/zscaler-terraformer/pull/361) - Fixed formatting for the attribute `static_location_groups` in `zia_location_management` 
- [PR #361](https://github.com/zscaler/zscaler-terraformer/pull/361) - Fixed version setting in `zscaler-terrafromer --version` flag command
- [PR #361](https://github.com/zscaler/zscaler-terraformer/pull/361) - Fixed `zpa_posture_profile` and `zpa_trusted_network` data source mapping within `zpa_policy_access_rule`

## 2.1.5 (December, 1 2025)

### Notes

- Release date: **(December, 1 2025)**
- Supported Terraform version: **v1.x.x**

## **🎉 New Features**

- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Added full support for ZTC (Zscaler Threat Protection Cloud Connector) provider with 14 resources: `ztc_ip_destination_groups`, `ztc_ip_source_groups`, `ztc_ip_pool_groups`, `ztc_network_services`, `ztc_network_service_groups`, `ztc_account_groups`, `ztc_public_cloud_info`, `ztc_location_template`, `ztc_provisioning_url`, `ztc_traffic_forwarding_rule`, `ztc_traffic_forwarding_dns_rule`, `ztc_traffic_forwarding_log_rule`, `ztc_forwarding_gateway`, `ztc_dns_forwarding_gateway`

## **🐛 Bug Fixes**

- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Added context-aware data source and resource mappings to prevent attribute name collisions between ZIA and ZTC providers (e.g., `dest_ip_groups`, `src_ip_groups`, `nw_services` now correctly map to provider-specific resources)
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Added `proxy_gateway` attribute mapping support for `ztc_traffic_forwarding_rule` with proper set-style block handling (id and name)
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Excluded computed attributes `prov_url` and `template_id` from HCL generation to prevent "Value for unconfigurable attribute" errors
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Fixed state file reading to gracefully handle missing state files instead of crashing with fatal error
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Optimized ZPA policy post-processing to only run when ZPA resources are being imported (skipped for ZIA/ZTC-only imports)
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Added nesting block support for ZTC forwarding rules with proper attribute formatting for `dest_ip_groups`, `nw_services`, `nw_service_groups`, `src_workload_groups`, `src_ip_groups`, `locations`, `location_groups`
- [PR #356](https://github.com/zscaler/zscaler-terraformer/pull/356) - Fixed resource reference replacement to prioritize managed resource imports over data source references when both are available

## 2.1.4 (November, 10 2025)

### Notes

- Release date: **(November, 10 2025)**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**
- [PR #351](https://github.com/zscaler/zscaler-terraformer/pull/351) - Remove data source match cap so large rule sets process all associations

## 2.1.3 (November, 4 2025)

### Notes

- Release date: **(November, 4 2025)**
- Supported Terraform version: **v1.x.x**

## **🐛 Bug Fixes**
- [PR #346](https://github.com/zscaler/zscaler-terraformer/pull/346) - Upgraded to [Zscaler GO SDK v3.8.1](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.8.1)

## 2.1.2 (October, 8 2025)

### Notes

- Release date: **(October,8 2025)**
- Supported Terraform version: **v1.x.x**

### Enhancements

## **🐛 Bug Fixes**
- [PR #335](https://github.com/zscaler/zscaler-terraformer/pull/335) - Fixed tool version automated update

## 2.1.1 (October, 6 2025)

### Notes

- Release date: **(October,6 2025)**
- Supported Terraform version: **v1.x.x**

### Enhancements

## **🐛 Bug Fixes**
- [PR #334](https://github.com/zscaler/zscaler-terraformer/pull/334) - Fixed ZIA resource import failures due to license/authorization errors. Now gracefully skips resources that require OneAPI access or are not licensed, allowing import to continue with other resources instead of failing entirely.

## 2.1.0 (September, 24 2025)

### Notes

- Release date: **(September,24 2025)**
- Supported Terraform version: **v1.x.x**

### Enhancements

## **🐛 Bug Fixes**
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **fix**: Resolved terraform drift issues by avoiding unnecessary data source creation for imported resources
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **fix**: Fixed `workload_groups` attribute missing `id` field in non-dlp resource types
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **fix**: Added automatic cleanup of empty data source attribute blocks that caused validation errors
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **fix**: Fixed ZPA license error detection to properly identify `authz.featureflag.permission.denied` errors and skip unlicensed resources

## **✨ Enhancements**
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added automatic data source ID replacement system for attribute references
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Implemented configurable attribute-to-data-source mapping system for easy extensibility
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added automatic generation of `datasource.tf` file with required data sources
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Implemented intelligent reference resolution (resource refs vs data source refs)
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added special handling for `workload_groups` attribute with both `id` and `name` field replacement
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Extended `workload_groups` support to all resource types (zia_firewall_filtering_rule, zia_dlp_web_rules, zia_url_filtering_rules, zia_ssl_inspection_rules)
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **perf**: Optimized post-processing to run once at import completion instead of per-resource
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **perf**: Added timeout protection and performance safeguards to prevent hanging
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Implemented comprehensive import summary report with statistics and emoji styling
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **improvement**: Enhanced logging with emojis and removed debug noise for better user experience
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added comprehensive ZPA policy data source mapping for complex operand conditions with object type support (SCIM, SAML, POSTURE, TRUSTED_NETWORK, MACHINE_GRP)
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added support for new ZPA resources: `zpa_policy_inspection_rule`, `zpa_policy_isolation_rule`, `zpa_pra_credential_pool`, `zpa_user_portal_controller`, `zpa_user_portal_link`, `zpa_c2c_ip_ranges`, `zpa_private_cloud_group`
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added support for new ZIA resources: `zia_nat_control_rules`, `zia_mobile_malware_protection_policy`, `zia_ftp_control_policy`, `zia_virtual_service_edge_cluster`, `zia_virtual_service_edge_node`, `zia_risk_profiles`, `zia_workload_groups`, `zia_subscription_alert`, `zia_forwarding_control_proxies`
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Extended data source mapping support for `services` and `nw_services` attributes to `zia_firewall_filtering_network_service`
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added ZPA Cloud Browser Isolation support with `banner_id`, `region_ids` data source mappings for `zpa_cloud_browser_isolation_external_profile`
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added ZPA Service Edge Group support with `service_edges` and `trusted_networks` data source mappings
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added `--support` flag to display regional Zscaler support contact information
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added `--collect-logs` flag for automatic SDK debug logging with silent console operation
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added `--validate` flag for automatic terraform validation with enhanced error handling
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Made colored progress bar the default behavior with `--no-progress` flag to disable and `--verbose` for detailed logs
- [PR #329](https://github.com/zscaler/zscaler-terraformer/pull/329) - **feat**: Added `--prefix` flag for shorter terraform resource names (e.g., `sgio_14669` vs `zpa_pra_credential_controller_14669`)

## 2.0.19 (September, 11 2025)

### Notes

- Release date: **(September,11 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #323](https://github.com/zscaler/zscaler-terraformer/pull/323) - Fix empty heredoc blocks causing Terraform drift by omitting empty attributes entirely for notification text fields
- [PR #323](https://github.com/zscaler/zscaler-terraformer/pull/323) - Fix VPN credentials block in zia_location_management to skip empty ip_address attribute for UFQDN type credentials
- [PR #323](https://github.com/zscaler/zscaler-terraformer/pull/323) - Fix ZPA license error handling to gracefully skip resources when encountering feature flag permission denied errors instead of failing completely

## 2.0.18 (September, 5 2025)

### Notes

- Release date: **(September, 5 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #319](https://github.com/zscaler/zscaler-terraformer/pull/319) - **fix**: Resolve `lss_app_connector_group` attribute inconsistency between HCL generation and state file for `zpa_app_connector_group` resource
- [PR #319](https://github.com/zscaler/zscaler-terraformer/pull/319) - **fix**: Exclude empty `app_connector_groups` and `app_server_groups` blocks from HCL generation for `zpa_policy_access_rule` resource

## 2.0.17 (September, 4 2025)

### Notes

- Release date: **(September, 4 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #318](https://github.com/zscaler/zscaler-terraformer/pull/318) - **fix**: Exclude computed `val` attribute from HCL generation for `zia_url_categories` resource

## 2.0.16 (August, 27 2025)

### Notes

- Release date: **(August, 27 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #316](https://github.com/zscaler/zscaler-terraformer/pull/316) Fixed `--version` flag to display comprehensive version information
    - The `--version flag now shows the same detailed output as the version command
    - Includes Zscaler Terraformer version, Terraform version, platform info, and update notifications
    - Previously, `--version` showed minimal information or no output at all
    - Both zscaler-terraformer `--version` and zscaler-terraformer version now provide consistent output

- [PR #316](https://github.com/zscaler/zscaler-terraformer/pull/316) - Updated ZIA `zia_firewall_filtering_rule` resource to allow the import of predefined rules.
    **NOTE 1** Zscaler Cloud Firewall contain default and predefined rules which are placed in their respective orders. These rules `CANNOT` be deleted. When configuring your rules make sure that the `order` attributue value consider these pre-existing rules so that Terraform can place the new rules in the correct position, and drifts can be avoided. i.e If there are 2 pre-existing rules, you should start your rule order at `3` and manage your rule sets from that number onwards. The provider will reorder the rules automatically while ignoring the order of pre-existing rules, as the API will be responsible for moving these rules to their respective positions as API calls are made.

- [PR #316](https://github.com/zscaler/zscaler-terraformer/pull/316) - Fixed heredoc for supported attributes on ZIA resource `zia_end_user_notification` resource.
    ## Important Notes

    **Text Attributes and CSS Styling**: When setting attributes such as `custom_text`, `url_cat_review_text`, `security_review_text`, `web_dlp_review_text`, `caution_custom_text`, `idp_proxy_notification_text`, and `quarantine_custom_notification_text`, we recommend using heredocs (EOT) especially when including CSS stylesheets. This ensures proper formatting and readability of complex text content.

    **JavaScript Limitation**: The ZIA API currently does not accept JavaScript tags in notification text attributes. Using JavaScript tags will result in an HTTP 406 Rejected error. For more information on customizing EUN CSS styles, see the [Zscaler documentation](https://help.zscaler.com/zia/customizing-euns-css-styles).

#### Enhancements 

- [PR #316](https://github.com/zscaler/zscaler-terraformer/pull/316) Added support to new attribute `receiver` in the `zia_dlp_web_rules`.

## 2.0.15 (August, 22 2025)

### Notes

- Release date: **(August, 22 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #312](https://github.com/zscaler/zscaler-terraformer/pull/312) Fixed `zia_forwarding_control_zpa_gateway` resource to properly handle `zpa_app_segments` and `zpa_server_group` nested blocks with `external_id` and `name` attributes, ensuring correct HCL generation and Terraform state synchronization.

## 2.0.14 (August, 22 2025)

### Notes

- Release date: **(August, 22 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #311](https://github.com/zscaler/zscaler-terraformer/pull/311) Added special edge case formatting for `zia_url_filtering_rules` to handle the attribute `cbi_profile`.

## 2.0.13 (August, 19 2025)

### Notes

- Release date: **(August, 19 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #311](https://github.com/zscaler/zscaler-terraformer/pull/311) Fixed `routable_ip` attribute in `zia_traffic_forwarding_static_ip` due to inconsistent non camelCase standard attribute.
- [PR #311](https://github.com/zscaler/zscaler-terraformer/pull/311) Included `zia_forwarding_control_rule` resource in the special nesting function to handle nested ID attributes format.
- [PR #311](https://github.com/zscaler/zscaler-terraformer/pull/311) Added special edge case formatting for `zia_url_filtering_rules` to handle the attribute `cbi_profile`.
- [PR #311](https://github.com/zscaler/zscaler-terraformer/pull/311) Upgraded to [Zscaler-SDK-GO](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.6.0)

## 2.0.12 (August, 15 2025)

### Notes

- Release date: **(August, 15 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #308](https://github.com/zscaler/zscaler-terraformer/pull/308) Fixed import failures for `zia_url_categories` when description field contains special characters
    - Resolves inconsistent behavior where URL category imports would fail when descriptions contained operators like `&&, &*&, ||,` etc.
    - Added proper string normalization for description fields to prevent Terraform parsing errors
    - Isolated fix affecting only `zia_url_categories` resource description handling
- [PR #308](https://github.com/zscaler/zscaler-terraformer/pull/308) Fixed `workload_groups` block in `zia_dlp_web_rules` to include both id and name fields
    - Resolves issue where `workload_groups` blocks only contained name field instead of both id and name as expected by the provider
    - Added targeted handling for `workload_groups` in zia_dlp_web_rules resource to properly generate HCL with both fields
    - Isolated fix affecting only the `workload_groups` block in `zia_dlp_web_rules` resources

## 2.0.11 (August, 13 2025)

### Notes

- Release date: **(August, 13 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #307](https://github.com/zscaler/zscaler-terraformer/pull/307). Fixed `zia_sandbox_rules` to exclude the `url_categories` attribute when not explicitly present in the API response, preventing incorrect HCL generation.
- [PR #307](https://github.com/zscaler/zscaler-terraformer/pull/307). Added `zia_sandbox_rules` to nesting function to parse nested attributes

## 2.0.10 (August, 6 2025)

### Notes

- Release date: **(August, 6 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #306](https://github.com/zscaler/zscaler-terraformer/pull/306). Fixed `zia_firewall_filtering_destination_groups` to properly format the attribute `countries` in the HCL to comply with ISO 3166 Alpha-2 format.
- [PR #306](https://github.com/zscaler/zscaler-terraformer/pull/306). Implemented temporary workaround to `zia_dlp_dictionaries` to exclude the attribute `confidence_level_for_predefined_dict` from custom dictionaries. 
    **NOTE**: Issue will be addressed at the API level at a later date and the workaround removed.

## 2.0.9 (July, 31 2025)

### Notes

- Release date: **(July, 31 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #305](https://github.com/zscaler/zscaler-terraformer/pull/305). Fixed `zia_url_categories` and Upgraded to [Zscaler-SDK-GO v3.5.7](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.5.6)

## 2.0.8 (July, 24 2025)

### Notes

- Release date: **(July, 24 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #300](https://github.com/zscaler/zscaler-terraformer/pull/300). Fixed `zia_url_categories` and Upgraded to [Zscaler-SDK-GO v3.5.6](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v3.5.6)

## 2.0.7 (July, 22 2025)

### Notes

- Release date: **(July, 22 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #299](https://github.com/zscaler/zscaler-terraformer/pull/299). Fixed `zia_ssl_inspection_rules` attribute conversion `http2_enabled`

## 2.0.6 (July, 21 2025)

### Notes

- Release date: **(July, 21 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #298](https://github.com/zscaler/zscaler-terraformer/pull/298). Upgraded to GO SDK v3.5.2

## 2.0.5 (May, 20 2025)

### Notes

- Release date: **(May, 20 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #289](https://github.com/zscaler/zscaler-terraformer/pull/289). Fixed ZIA Non-standard camelCase attribute conversion for provider compatibility

## 2.0.4 (March, 26 2025)

### Notes

- Release date: **(March, 26 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #271](https://github.com/zscaler/zscaler-terraformer/pull/271). Fixed ZIA `zia_sandbox_rules` resource to exclude the import of default rule.
- [PR #271](https://github.com/zscaler/zscaler-terraformer/pull/271). Fixed version display information.

## 2.0.3 (February, 12 2025)

### Notes

- Release date: **(February, 10 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #260](https://github.com/zscaler/zscaler-terraformer/pull/260). Fixed ZIA `zia_ssl_inspection_rules` edge case attributes.
    - `show_eun`
    - `show_eunatp`
    **NOTE** The attribute `url_categories` is set in the HCL even when empty with the value of `ANY`. This will cause a drift; however, you can safely ignore it.
    
## 2.0.2 (February, 10 2025)

### Notes

- Release date: **(February, 10 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #259](https://github.com/zscaler/zscaler-terraformer/pull/259). Fixed `zia_url_filtering_rules` to auto-set the attribute `url_categories` to `ANY` whenever it's emtpy.
- [PR #259](https://github.com/zscaler/zscaler-terraformer/pull/259). Implemented edge case handling for the resource `zia_advanced_threat_settings` due to API camelCase return issue.
- [PR #259](https://github.com/zscaler/zscaler-terraformer/pull/259). Fixed the custom ID for the following resources:
  - `zia_auth_settings_urls`
  - `zia_sandbox_behavioral_analysis`
  - `zia_security_settings`
  - `zia_advanced_threat_settings`

## 2.0.1 (January, 31 2025)

### Notes

- Release date: **(January, 31 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #257](https://github.com/zscaler/zscaler-terraformer/pull/257). Fixed ZIA import resource for `zia_dlp_notification_templates` due to heredoc missformatting. - [Issue #253](https://github.com/zscaler/zscaler-terraformer/issues/253)
- [PR #257](https://github.com/zscaler/zscaler-terraformer/pull/257). Fixed ZIA import resource for `zia_end_user_notification` due to heredoc missformatting and attribute validation issue. - [Issue #254](https://github.com/zscaler/zscaler-terraformer/issues/254)
- [PR #257](https://github.com/zscaler/zscaler-terraformer/pull/257). Fixed ZIA import resources for: `zia_forwarding_control_rule` due to missing attribute `id` within the `zpa_gateway` block. - [Issue #255](https://github.com/zscaler/zscaler-terraformer/issues/255)
- [PR #257](https://github.com/zscaler/zscaler-terraformer/pull/257). Fixed ZIA import resources for: `zia_forwarding_control_zpa_gateway` due to missing attribute `type`. - [Issue #256](https://github.com/zscaler/zscaler-terraformer/issues/256)

## 2.0.0 (January, 29 2025) - BREAKING CHANGES

### Notes

- Release date: **(January, 29 2025)**
- Supported Terraform version: **v1.x**

#### Enhancements - Zscaler OneAPI Support

[PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252): The ZIA Terraform Provider now offers support for [OneAPI](https://help.zscaler.com/oneapi/understanding-oneapi) Oauth2 authentication through [Zidentity](https://help.zscaler.com/zidentity/what-zidentity).

**NOTE** As of version v2.0.0, Zscaler-Terraformer offers backwards compatibility to the Zscaler legacy API framework. This is the recommended authentication method for organizations whose tenants are still not migrated to [Zidentity](https://help.zscaler.com/zidentity/what-zidentity).

**NOTE** Notice that OneAPI and Zidentity is NOT currently supported for the following ZIA and ZPA clouds respectively: `zscalergov` and `zscalerten` or `GOV` and `GOVUS`. Refer to the [Legacy API Framework](#legacy-api-framework) for more information on how authenticate to these environments

### NEW - RESOURCES, DATA SOURCES

[PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252): The following new resources and data sources have been introduced:

- Added resource ``zia_sandbox_rules`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manage Sandbox Rules
- Added resource ``zia_firewall_dns_rule``[PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manage Cloud Firewall DNS Rules
- Added resource ``zia_firewall_ips_rule`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manage Cloud Firewall IPS Rules
- Added resource ``zia_file_type_control_rules`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manage File Type Control Rules
- Added resource ``zia_advanced_threat_settings`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages advanced threat configuration settings
- Added resource ``zia_atp_malicious_urls`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages malicious URLs added to the denylist in ATP policy
- Added resource ``zia_atp_security_exceptions`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Security Exceptions (URL Bypass List) for the ATP policy
- Added resource ``zia_advanced_settings`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Advanced Settings configuration. [Configuring Advanced Settings](https://help.zscaler.com/zia/configuring-advanced-settings)
- Added resource ``zia_atp_malware_inspection`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Advanced Threat Protection Malware Inspection configuration. [Malware Protection](https://help.zscaler.com/zia/policies/malware-protection)
- Added resource ``zia_atp_malware_protocols`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Advanced Threat Protection Malware Protocols configuration. [Malware Protection](https://help.zscaler.com/zia/policies/malware-protection)
- Added and resource ``zia_atp_malware_settings`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Advanced Threat Protection Malware Settings. [Malware Protection](https://help.zscaler.com/zia/policies/malware-protection)
- Added and resource ``zia_atp_malware_policy`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages Advanced Threat Protection Malware Policy. [Malware Protection](https://help.zscaler.com/zia/policies/malware-protection)
- Added resource ``zia_end_user_notification`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Retrieves information of browser-based end user notification (EUN) configuration details.[Understanding Browser-Based End User Notifications](https://help.zscaler.com/zia/understanding-browser-based-end-user-notifications)
- Added resource ``zia_url_filtering_and_cloud_app_settings`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages the URL and Cloud App Control advanced policy settings.[Configuring Advanced Policy Settings](https://help.zscaler.com/zia/configuring-advanced-policy-settings)
- Added resource ``zia_ssl_inspection_rules`` [PR #252](https://github.com/zscaler/zscaler-terraformer/pull/252) :rocket: - Manages SSL Inspection Rules.

## 1.3.6 (January, 5 2025)

### Notes

- Release date: **(January, 5 2025)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #244](https://github.com/zscaler/zscaler-terraformer/pull/244). Fixed ZIA import resources for: `zia_dlp_web_rules` to exclude attributes `auditor`, `icap_server`, and `notification_template`, when not populated.
- [PR #244](https://github.com/zscaler/zscaler-terraformer/pull/244). Fixed ZIA import resources for: `zia_firewall_filtering_rule` to reformat the attribute values `dest_countries` and `source_countries` during HCL generation.
- [PR #244](https://github.com/zscaler/zscaler-terraformer/pull/244). Upgraded tool to GO SDK v2.74.2 to fix ZPA import resource `zpa_service_edge_group`.

## 1.3.5 (November, 7 2024)

### Notes

- Release date: **(November, 7  2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #233](https://github.com/zscaler/zscaler-terraformer/pull/233). Applied license error handling to all ZPA privileged remote access resources.

## 1.3.4 (November, 4 2024)

### Notes

- Release date: **(November, 4  2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #232](https://github.com/zscaler/zscaler-terraformer/pull/232). Fixed loop condition during resource import `zpa_inspection_custom_controls`

### Internal Changes
- [PR #232](https://github.com/zscaler/zscaler-terraformer/pull/232). Upgraded to [Zscaler-SDK-GO v2.732.0](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v2.732.0)

## 1.3.3 (September, 26 2024)

### Notes

- Release date: **(September, 26 2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #227](https://github.com/zscaler/zscaler-terraformer/pull/227). Implemented dedicated ZIA License Error Handling to skip unlicensed features during import.
- [PR #227](https://github.com/zscaler/zscaler-terraformer/pull/227). Fixed ZIA resource `zia_dlp_web_rules` nested attributes: `auditor`, `icap_server` and `notification_template` to ensure proper data type import as `TypeSet` instead of `TypeList`.

## 1.3.2 (August, 20 2024)

### Notes

- Release date: **(August, 13 2024)**
- Supported Terraform version: **v1.x.x**

### Enhancements
- [PR #223](https://github.com/zscaler/zscaler-terraformer/pull/223). Added support to chocolatey package manager installation for Windows.

## 1.3.1 (August, 13 2024)

### Notes

- Release date: **(August, 13 2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes
- [PR #220](https://github.com/zscaler/zscaler-terraformer/pull/220). Fixed help menu options for more clarity
- [PR #220](https://github.com/zscaler/zscaler-terraformer/pull/220). Implemented enhanced error handling

## 1.3.0 (July, 11 2024)

### Notes

- Release date: **(July, 11 2024)**
- Supported Terraform version: **v1.x.x**

### Enhancements
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). The tool now creates a ``outputs.tf`` file containg the `id` export of each invidual exported resource.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). The tool now displays a message when the resource import is successful.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). The following new flag has been introduced `--supported-resources=`. When using the following syntax: `zscaler-terraformer --supported-resources="zpa"` or `zscaler-terraformer --supported-resources="zia"` a list of all current supported resources is displayed in table format.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). The tool now displays a warning message when the imported resource contain attributes that may carry sensitive values i.e `passwords`. Notice that the value is not included in the HCL code for security reasons.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Re-introduced support for the import of the following resources:
    - `zpa_application_segment_browser_access`
    - `zpa_application_segment_inspection`
    - `zpa_application_segment_pra`

- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Introduced support for the import of the following ZPA Privileged Remote Access resources:
    - `zpa_pra_approval_controller`
    - `zpa_pra_console_controller`
    - `zpa_pra_credential_controller`
    - `zpa_pra_portal_controller`

- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Introduced support for the import of the following Cloud Browser Isolation resources:
    - `zpa_cloud_browser_isolation_banner`
    - `zpa_cloud_browser_isolation_certificate`
    - `zpa_cloud_browser_isolation_external_profile`

### Bug Fixes
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Fixed issues with credential with inline credential authentication.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Fixed importing of ZIA resource ``zia_dlp_web_rules`` attribute blocks:
    - `icap_server`
    - `notification_templates`
    - `auditor`
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Fixed importing of ZPA resource ``zpa_inspection_custom_controls`` `rules` block.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Fixed authentication methods to support both environment variables and inline credentials.

### Deprecations
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213) Deprecated the following ZIA resources:
    - `zia_user_management`
    - `zia_admin_users`
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213) Temporary deprecation of the resources: `zpa_inspection_profile`

- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213) Deprecated support to authentication via ``credentials.json`` file. The Tool now supports environment variables and inline based credentials. See [README](https://github.com/zscaler/zscaler-terraformer?tab=readme-ov-file#authentication) for further details.

### Internal Changes
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). The tool introduced two new internal environment variables for development purposes: ``ZPA_PROVIDER_NAMESPACE`` and ``ZIA_PROVIDER_NAMESPACE``. By setting these enviornment variables it allows a developer to leverage a local Terraform Provider installation for testing purposes. i.e ``export ZPA_PROVIDER_NAMESPACE=zscaler.com/zpa/zpa``. This will force the tool to use a local provider binary installation. If not set, then the tool will download the latest version of the provider from the Terraform registry.
- [PR #213](https://github.com/zscaler/zscaler-terraformer/pull/213). Implemented new code structure for better code management.

## 1.2.2 (June, 20 2024)

### Notes

- Release date: **(June, 20 2024)**
- Supported Terraform version: **v1.x.x**

### Deprecations
- [PR #206](https://github.com/zscaler/zscaler-terraformer/pull/206) Deprecated the following ZPA resource:
    - `zpa_application_segment_browser_access`
    - `zpa_application_segment_inspection`
    - `zpa_application_segment_pra`

## 1.2.1 (June, 13 2024)

### Notes

- Release date: **(June, 13 2024)**
- Supported Terraform version: **v1.x.x**

### Fixes
- [PR #203](https://github.com/zscaler/zscaler-terraformer/pull/203) Improved the command ``zscaler-terraformer version`` output to display the CLI version, terraform version and latest available version.

## 1.2.0 (June, 7 2024)

### Notes

- Release date: **(June, 7 2024)**
- Supported Terraform version: **v1.x.x**

### Deprecations
- [PR #199](https://github.com/zscaler/zscaler-terraformer/pull/199) Deprecated the following ZPA resource:
    - `zpa_cloud_browser_isolation_banner`
    - `zpa_cloud_browser_isolation_certificate`
    - `zpa_cloud_browser_isolation_external_profile`

### Fixes
- [PR #199](https://github.com/zscaler/zscaler-terraformer/pull/199) Implemented fix to resource `zpa_microtenant_controller`, to ignore the importing of `Default` Microtenant.

## 1.1.3 (May, 18 2024)

### Notes

- Release date: **(May, 18 2024)**
- Supported Terraform version: **v1.x.x**

### Fixes
- [PR #191](https://github.com/zscaler/zscaler-terraformer/pull/191) Fixed ZPA `provisioning_key` computed attribute. The attribute is now excluded from the HCL generation during the import process.

- [PR #191](https://github.com/zscaler/zscaler-terraformer/pull/191) Fixed ZPA `zpa_service_edge_group` to convert `is_public` attribute to expected bool format.

- [PR #191](https://github.com/zscaler/zscaler-terraformer/pull/191) Fixed ZPA `zpa_service_edge_group` to properly convert nested attribute blocks `service_edge` and `trusted_networks`

## 1.1.2 (May, 17 2024)

### Notes

- Release date: **(May, 17 2024)**
- Supported Terraform version: **v1.x.x**

### Fixes
- [PR #190](https://github.com/zscaler/zscaler-terraformer/pull/190) Fixed ZPA `provisioning_key` computed attribute. The attribute is now excluded from the HCL generation during the import process.

## 1.1.1 (May, 7 2024)

### Notes

- Release date: **(May, 7 2024)**
- Supported Terraform version: **v1.x.x**

### Fixes
- [PR #187](https://github.com/zscaler/zscaler-terraformer/pull/187) Fixed importing issue with `zia_url_filtering_rules` attributes: `override_users` and `override_groups`. Attributes are now correctly imported as a list of IDs.

## 1.1.0 (March, 7 2024)

### Notes

- Release date: **(March, 7 2024)**
- Supported Terraform version: **v1.x.x**

### Enhancements

- [PR #176](https://github.com/zscaler/zscaler-terraformer/pull/176) Updated [support guide](/docs/guides/support.md) with new Zscaler support model.
- [PR #176](https://github.com/zscaler/zscaler-terraformer/pull/176) Introduced importing support for the following ZIA resource(s):
    * ``zia_sandbox_behavioral_analysis``
### Fixes
- [PR #176](https://github.com/zscaler/zscaler-terraformer/pull/176) Fixed importing issue with the following ZIA resources:
    * ``zia_security_settings``
    * ``zia_url_categories``

## 1.0.3 (February, 29 2024)

### Notes

- Release date: **(February, 29 2024)**
- Supported Terraform version: **v1.x.x**

### Enhancements

- [PR #173](https://github.com/zscaler/zscaler-terraformer/pull/173) Introduced the ability to exclude multiple resource names during the importing process.

## 1.0.2 (February, 15 2024)

### Notes

- Release date: **(February, 15 2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #171](https://github.com/zscaler/zscaler-terraformer/pull/171) Fixed ZIA ``zia_forwarding_control_rule`` missformatted ID for `zpa_gateway` nested block `id` attribute.
- [PR #171](https://github.com/zscaler/zscaler-terraformer/pull/171) Implemented exclusion of pre-built unmanaged resources for ZIA.

## 1.0.1 (February, 14 2024)

### Notes

- Release date: **(February, 14 2024)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #170](https://github.com/zscaler/zscaler-terraformer/pull/170) Fixed ZIA ``zia_firewall_filtering_rule`` missformatted ID for rules containing the `users` nested block
- [PR #170](https://github.com/zscaler/zscaler-terraformer/pull/170) Upgraded to [Zscaler-SDK-GO v2.3.9](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v2.3.9)

## 1.0.0 (January, 30 2024)

### Notes

- Release date: **(January, 30 2024)**
- Supported Terraform version: **v1.x.x**

### Enhacements

- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZIA Custom ZPA Gateway import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZIA Forwarding Control Rule import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZIA DLP Engine import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZPA Microtenant import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZPA Browser Access import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZPA Cloud Browser Isolation Banner import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZPA Cloud Browser Isolation Certificate import.
- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) ✨ Added support for ZPA Cloud Browser Isolation External Profile import.

### Bug Fixes

- [PR #167](https://github.com/zscaler/zscaler-terraformer/pull/167) Fixed license error for ZPA unlicensed .

## 0.3.4 (December, 11 2023)

### Notes

- Release date: **(December, 11 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #151](https://github.com/zscaler/zscaler-terraformer/pull/151) Fixed ZIA ``zia_admin_users`` resource schema
- [PR #151](https://github.com/zscaler/zscaler-terraformer/pull/151) Upgraded to [Zscaler-SDK-GO v2.2.2](https://github.com/zscaler/zscaler-sdk-go/releases/tag/v2.2.2)

## 0.3.3 (October 18, 2023)

### Notes

- Release date: **(August 18, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #139](https://github.com/zscaler/zscaler-terraformer/pull/139) Fixed ZIA ``zia_location_management`` resource to ensure sub-locations are also imported.

## 0.3.2 (October 3, 2023)

### Notes

- Release date: **(October 3, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #134](https://github.com/zscaler/zscaler-terraformer/pull/134) Implement condition to exclude ``applications`` block from the ZPA resources `zpa_segment_group` and `zpa_server_group`.

## 0.3.1 (August 25, 2023)

### Notes

- Release date: **(August 25, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #123](https://github.com/zscaler/zscaler-terraformer/pull/123) Implemented feature flag check to `zpa_app_connector_group` to ensure import continues when error `Feature flag ui.waf disabled` error is returned.

## 0.3.0 (June 21, 2023)

### Notes

- Release date: **(June 21, 2023)**
- Supported Terraform version: **v1.x.x**

### Enhancements

- [PR #97](https://github.com/zscaler/zscaler-terraformer/pull/97) Each generated resource, will not contain the internal numeric ID generated by the ZPA Cloud. This will prevent potential name duplication during the import process.
- [PR #115](https://github.com/zscaler/zscaler-terraformer/pull/115) The Zscaler Terraformer tool now checks for existing Terraform binary version installations. If the binary is not installed, ZT will automatically download and install the latest terarform binary.
- [PR #116](https://github.com/zscaler/zscaler-terraformer/pull/116) All imported resources will not contain the following message: ``__generated__ by Zscaler Terraformer from [Resource Name]`` in the auto-generated configuration file.

### Bug Fixes

- [PR #96](https://github.com/zscaler/zscaler-terraformer/pull/96) - Fixed import of ``zpa_segment_group`` and ``zpa_server_group`` resources where the ``applications`` attribute was being imported as a Set instead of a list of IDs.

## 0.2.2 (March 01, 2023)

### Notes

- Release date: **(March 01, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #81](https://github.com/zscaler/zscaler-terraformer/pull/81) Fixed issue where the tool was not import the resource ``zia_traffic_forwarding_gre_tunnel``
- [PR #81](https://github.com/zscaler/zscaler-terraformer/pull/81) Fixed multiple issues where computed IDs for ``zia_traffic_forwarding_gre_tunnel`` and ``zia_traffic_forwarding_static_ip`` was being included in the generated HCL configuration. The fix will remove any automatic computed values generated by the upstream API.
- [PR #81](https://github.com/zscaler/zscaler-terraformer/pull/81) Fixed multiple documentation and test issues

## 0.2.1 (January 31, 2023)

### Notes

- Release date: **(January 31, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #60](https://github.com/zscaler/zscaler-terraformer/pull/60) Fixed ``zia_traffic_forwarding_static_ip`` attributes ``latitude`` and ``longitude`` to return float instead of a rounded value

## 0.2.0 (January 31, 2023)

### Notes

- Release date: **(January 31, 2023)**
- Supported Terraform version: **v1.x.x**

### Bug Fixes

- [PR #60](https://github.com/zscaler/zscaler-terraformer/pull/60) Fixed ``zia_traffic_forwarding_static_ip`` attributes ``latitude`` and ``longitude`` to return float instead of a rounded value

### Enhancements

- [PR #61](https://github.com/zscaler/zscaler-terraformer/pull/61) The tool now will format the internal resource name according to the name of the resource upstream without appending the resource ID.

## 0.1.0 (December 5, 2022)

### Notes

- Release date: **(December 5, 2022)**
- Supported Terraform version: **v1.x.x**

### Enhancements

- [PR #43](https://github.com/zscaler/zscaler-sdk-go/pull/43) Included new flag command ``--exclude`` to allow for the exclusion of specific resources when importing all provider resources.
- [PR #44](https://github.com/zscaler/zscaler-sdk-go/pull/44) Included new flag command ``--version`` to display the version of the zscaler-terraformer tool in use to facilitate troubleshooting.

### Bug Fixes

- [PR #42](https://github.com/zscaler/zscaler-sdk-go/pull/42) Fixed issue with resource import ``zia_url_categories`` where the parameter ``super_category = USER_DEFINED`` was not being set.

## 0.0.1 (November 17, 2022)

### Notes

- Release date: **(November 17, 2022)**
- Supported Terraform version: **v1.x.x**

🎉 **Initial Release** 🎉
