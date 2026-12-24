package retention

import (
	"encoding/json"
	"fmt"
	"net/http"

	"imuslab.com/zoraxy/mod/utils"
)

// HandlePolicy handles GET (load) and POST (update, as JSON body) of the data retention policy
func (m *Manager) HandlePolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		js, err := json.Marshal(m.GetPolicy())
		if err != nil {
			utils.SendErrorResponse(w, "Failed to marshal data retention policy: "+err.Error())
			return
		}
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		var policy Policy
		if err := json.NewDecoder(r.Body).Decode(&policy); err != nil {
			utils.SendErrorResponse(w, "Invalid JSON: "+err.Error())
			return
		}
		if err := m.SetPolicy(policy); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		m.log(fmt.Sprintf("Updated data retention policy: enabled=%t, statisticsRetentionDays=%d, logRetentionDays=%d, anonymizeIP=%t, stripRefererQuery=%t",
			policy.Enabled, policy.StatisticsRetentionDays, policy.LogRetentionDays, policy.AnonymizeIP, policy.StripRefererQuery), nil)
		utils.SendOK(w)
	default:
		utils.SendErrorResponse(w, "Method not allowed")
	}
}
