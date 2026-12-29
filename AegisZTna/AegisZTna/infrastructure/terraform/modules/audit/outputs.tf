output "action_group_id" {
  value       = azurerm_monitor_action_group.audit_action_group.id
  description = "Resource ID of the Azure Monitor audit action group."
}

output "activity_log_alert_ids" {
  value       = { for k, v in azurerm_monitor_activity_log_alert.infrastructure_change_alerts : k => v.id }
  description = "Map of Activity Log alert resource IDs monitoring infrastructure mutations."
}

output "eventgrid_system_topic_id" {
  value       = azurerm_eventgrid_system_topic.rg_events_topic.id
  description = "Resource ID of the Event Grid System Topic capturing Resource Group events."
}
