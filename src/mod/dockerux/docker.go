//go:build !windows
// +build !windows

package dockerux

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/moby/moby/client"
	"imuslab.com/zoraxy/mod/utils"
)

func (d *UXOptimizer) HandleDockerAvailable(w http.ResponseWriter, r *http.Request) {
	js, _ := json.Marshal(d.RunninInDocker)
	utils.SendJSONResponse(w, string(js))
}

func (d *UXOptimizer) HandleDockerContainersList(w http.ResponseWriter, r *http.Request) {
	apiClient, err := client.New(client.FromEnv)
	if err != nil {
		d.SystemWideLogger.PrintAndLog("Docker", "Unable to create new docker client", err)
		utils.SendErrorResponse(w, "Docker client initiation failed")
		return
	}
	defer func() { _ = apiClient.Close() }()

	containers, err := apiClient.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	if err != nil {
		d.SystemWideLogger.PrintAndLog("Docker", "List docker container failed", err)
		utils.SendErrorResponse(w, "List docker container failed")
		return
	}

	/*
		UI is currently not consuming the docker network list.
		Removing the list fixes https://github.com/tobychui/zoraxy/issues/1339 for now.

		networks, err := apiClient.NetworkList(context.Background(), client.NetworkListOptions{})
		if err != nil {
			d.SystemWideLogger.PrintAndLog("Docker", "List docker network failed", err)
			utils.SendErrorResponse(w, "List docker network failed")
			return
		}
	*/

	result := map[string]interface{}{
		//"network":    networks.Items,
		"containers": containers.Items,
	}

	js, err := json.Marshal(result)
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}

	utils.SendJSONResponse(w, string(js))
}
