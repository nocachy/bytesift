FROM php:8.4-cli-alpine

WORKDIR /workspace

# Install common extensions just in case (curl/mbstring are built-in on 8.4-cli-alpine)
EXPOSE 8080

CMD ["php", "-S", "0.0.0.0:8080", "router.php"]
