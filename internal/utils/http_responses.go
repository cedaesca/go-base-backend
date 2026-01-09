package utils

import "net/http"

func HandleDataResponse(w http.ResponseWriter, statusCode int, data ResponseData) {
	WriteJSON(w, statusCode, Envelope{"data": data})
}
