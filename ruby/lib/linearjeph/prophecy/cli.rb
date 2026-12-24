# frozen_string_literal: true

require "json"

module Linearjeph
  module Prophecy
    # prophecy scan [dir] [--send]
    # prophecy import <events|customers> <file.csv|file.json>
    # prophecy oracle tools [--json]
    # prophecy oracle <tool> [--input file.json|-] [--save] [--json]
    # Keys: LINEARJEPH_INGEST_KEY, LINEARJEPH_SECRET_KEY, LINEARJEPH_ENDPOINT.
    module Cli
      TOP = %w[ts uid name kind feature amount currency id signup_at plan mrr country channel].freeze

      module_function

      def run(args, out = $stdout, err = $stderr, input = $stdin)
        case args.first
        when "oracle"
          oracle(args[1..], out, err, input)
        when "scan"
          rest = args[1..]
          send = rest.delete("--send")
          dir = rest.first || "."
          begin
            m = Scanner.new.scan(dir)
            if send
              client.send_manifest(m)
              out.puts format("manifest sent: %d files in %d languages, %d routes, %d dependencies",
                              m["languages"].values.sum, m["languages"].size, m["routes"].size, m["dependencies"].size)
            else
              out.puts JSON.pretty_generate(m)
            end
            0
          rescue StandardError => e
            err.puts "#{send ? 'send' : 'scan'} failed: #{e.message}"
            1
          end
        when "import"
          return usage(err) unless args.size == 3

          begin
            rows = load_rows(args[2], args[1])
            res = client.import_history(args[1], rows) { |d, t| err.puts "imported #{d}/#{t}" }
            out.puts "accepted #{res['accepted']}, rejected #{res['rejected']}"
            res["errors"].each { |e| err.puts "  #{e}" }
            0
          rescue StandardError => e
            err.puts "import failed: #{e.message}"
            1
          end
        else
          usage(err)
        end
      end

      def usage(err)
        err.puts "usage: prophecy scan [dir] [--send]\n       prophecy import <events|customers> <file.csv|file.json>\n       prophecy oracle tools|<tool> [--input file.json|-] [--save] [--json]"
        2
      end

      def oracle(args, out, err, stdin)
        rest = args.dup
        json = rest.delete("--json")
        save = !rest.delete("--save").nil?
        at = rest.index("--input")
        file = at && rest.slice!(at, 2)[1]
        tool = rest.shift
        return usage(err) if tool.nil? || tool.start_with?("-") || !rest.empty? || (at && file.nil?)

        if tool == "tools"
          cat = client.oracle_tools
          if json
            out.puts JSON.pretty_generate(cat)
          else
            Array(cat["tools"]).each { |t| out.puts format("%-24s %-10s %s", t["key"], t["basis"], t["title"]) }
          end
          return 0
        end
        body = {}
        if file
          text = file == "-" ? stdin.read : File.read(file)
          body = begin
            JSON.parse(text)
          rescue JSON::ParserError # its message quotes the input
            nil
          end
          unless body.is_a?(Hash)
            err.puts "input is not a JSON object"
            return 1
          end
        end
        res = client.oracle(tool, body, save: save)
        json || res.plain.nil? ? out.puts(JSON.pretty_generate(res.raw)) : print_plain(res, out)
        0
      rescue StandardError => e
        err.puts "oracle failed: #{e.message}"
        1
      end

      def print_plain(res, out)
        p = res.plain
        out.puts "#{res.title}\n\nWhat this is: #{p.what}\nWhat it means: #{p.means}\nWhat to do next: #{p.next}\n" \
                 "How far to rely on it: #{p.trust}"
        return if p.words.empty?

        out.puts "\nWords used:"
        p.words.each { |w| out.puts "  #{w['term']}: #{w['meaning']}" }
      end

      def client
        Client.new(ingest_key: ENV["LINEARJEPH_INGEST_KEY"], secret_key: ENV["LINEARJEPH_SECRET_KEY"],
                   endpoint: ENV["LINEARJEPH_ENDPOINT"] || DEFAULT_ENDPOINT, start_thread: false)
      end

      def load_rows(path, kind)
        raise Error, "file not found: #{path}" unless File.file?(path)

        if path.downcase.end_with?(".json")
          raw = JSON.parse(File.read(path))
          list = raw.is_a?(Array) ? raw : raw["rows"]
          raise Error, 'expected a JSON array of objects (or {"rows": [...]})' unless list.is_a?(Array)

          return list.select { |r| r.is_a?(Hash) }
        end
        require "csv"
        CSV.read(path, headers: true).map do |rec|
          row = {}
          props = {}
          rec.to_h.each do |h, v|
            h = h.to_s.strip
            next if v.nil? || v == ""

            if %w[amount mrr].include?(h)
              row[h] = Float(v, exception: false) || next
            elsif h.start_with?("props.")
              props[h.delete_prefix("props.")] = v
            elsif TOP.include?(h)
              row[h] = v
            else
              props[h] = v
            end
          end
          row[kind == "customers" ? "traits" : "props"] = props unless props.empty?
          row
        end
      end
    end
  end
end
