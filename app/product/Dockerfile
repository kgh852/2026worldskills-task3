FROM alpine
RUN apk add --no-cache ca-certificates tzdata tcpdump ngrep
COPY product /product
RUN chmod +x /product
EXPOSE 8080
ENTRYPOINT ["/product"]
