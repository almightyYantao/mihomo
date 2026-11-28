package route

import (
	"github.com/metacubex/mihomo/component/deviceproof"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

// deviceProofRouter is how the host app drives the handshake device proof:
// it reads the kernel's in-memory public key, has the device key sign a
// connection certificate for it, and installs the certificate.
func deviceProofRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getDeviceProof)
	r.Put("/", putDeviceProof)
	return r
}

func getDeviceProof(w http.ResponseWriter, r *http.Request) {
	epk, err := deviceproof.PublicKey()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	hasCert, exp := deviceproof.Status()
	render.JSON(w, r, render.M{"epk": epk, "has-cert": hasCert, "exp": exp})
}

func putDeviceProof(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Cert string `json:"cert"`
	}{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	if err := deviceproof.SetCert(req.Cert); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError(err.Error()))
		return
	}
	render.NoContent(w, r)
}
