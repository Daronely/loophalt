# Fixture: clean Ruby — the scanner must report ZERO findings here.
require 'open3'
require 'securerandom'
require 'json'

name = params[:name] || 'guest'
User.where("name = ?", name)
User.where(name: name)
User.find_by_sql(["SELECT * FROM users WHERE id = ?", params[:id]])

cmd = params[:cmd] || ''
allowed = %w[resize rotate]
if allowed.include?(cmd)
  puts "action: #{cmd}"
end

system("ls", "-la")
system("ls", cmd)
Open3.capture3("ls", "-la")
`ls -la`
%x[ls -la]

eval("1 + 1")

data = JSON.parse(params[:payload])
doc = YAML.safe_load(params[:yaml])

safe_token = SecureRandom.hex(32)
Digest::SHA256.hexdigest(password) # safe: SHA-256 is not in CRY001's list
Digest::MD5.hexdigest(File.read('logo.png')) # safe: checksum of non-secret data
otp = SecureRandom.random_number(1_000_000)

# a dice roll for the game
dice = rand(1..6)

# system(cmd) is dangerous — a comment naming a sink must stay silent
# params[:id] is validated upstream — a comment naming a source must not taint

user_params = params.require(:user).permit(:name, :email)
@user = User.new(user_params) # safe: Strong Parameters
@account.update(params[:account].permit(:name)) # safe: inline permit
User.new(name: params[:name]) # safe: explicit keys

method = params[:method] || 'show'
allowed_methods = %w[show index]
if allowed_methods.include?(method)
  obj.send(method) # safe: method name validated against an allowlist
end
obj.send(method) if allowed_methods.include?(method) # safe: trailing guard
obj.send(:show) # safe: literal symbol
user.public_send("show") # safe: literal string
klass_name = params[:klass]
raise 'bad class' unless %w[User Post].include?(klass_name)
klass_name.constantize # safe: class name validated against an allowlist
'User'.constantize # safe: literal class name
