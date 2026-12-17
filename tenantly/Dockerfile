FROM ruby:3.3-slim
WORKDIR /app
COPY Gemfile ./
RUN bundle install --quiet
COPY app.rb ./
ENV RACK_ENV=production
EXPOSE 8080
CMD ["bundle", "exec", "ruby", "app.rb"]
