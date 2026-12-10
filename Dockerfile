# Binaire statique sur une image distroless, utilisateur non-root.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openfga-k8s-authz .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/openfga-k8s-authz /openfga-k8s-authz
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/openfga-k8s-authz"]
