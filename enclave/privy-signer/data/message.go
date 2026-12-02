package data

type Message struct {
	Message string `json:"message"`
}

type HttpError struct {
	Code    int
	Message Message
}

// The error for a failure that is the enclave's or Privy's and not the caller's. It says
// nothing about the cause on purpose: the cause is in the logs, and is not the caller's to know.
func InternalServerError() *HttpError {
	return &HttpError{
		Code:    500,
		Message: Message{Message: "Internal Server Error"},
	}
}
