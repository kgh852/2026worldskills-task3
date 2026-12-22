FROM alpine
RUN apk add --no-cache ca-certificates tzdata tcpdump ngrep
COPY user /user
RUN chmod +x /user
EXPOSE 8080
ENTRYPOINT ["/user"]
