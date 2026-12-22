FROM alpine
RUN apk add --no-cache ca-certificates tzdata tcpdump ngrep
COPY stress /stress
RUN chmod +x /stress
EXPOSE 8080
ENTRYPOINT ["/stress"]
